// SPDX-License-Identifier: GPL-2.0
// Decisions on connections, sends and packets.

// Names a connection between two programs on this machine, the same way from both ends. Returns 0 for anything else.
// `sending` says whether the caller is the end that writes. Only loopback and the machine's own addresses count,
// so connections to other containers and to addresses that are rewritten on the way aren't followed.
static __always_inline int local_link(struct sock *sk, int sending, struct file_id *id)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;
    __u64 here = BPF_CORE_READ(sk, __sk_common.skc_num), there = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u64 mine = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr), theirs = BPF_CORE_READ(sk, __sk_common.skc_daddr), six = 0;
    if (!there)
        return 0;
    if (family == AF_INET6) {
        __u64 a[2], b[2];
        BPF_CORE_READ_INTO(&a, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&b, sk, __sk_common.skc_v6_daddr);
        // An IPv4 peer of an IPv6 socket is written as ::ffff:a.b.c.d, and must get the name its other end uses.
        if (b[0] || (__u32)b[1] != bpf_htonl(0xffff)) {
            if ((b[0] || b[1] != bpf_cpu_to_be64(1)) && (a[0] != b[0] || a[1] != b[1]))
                return 0;
            // Both ends have the same address here, so one copy is enough.
            mine = theirs = b[0] ^ (b[1] * 0x9E3779B97F4A7C15ULL);
            six = 1;
        }
    }
    if (!six && (theirs & 0xff) != 127 && mine != theirs)
        return 0;
    id->ino = sending ? (mine << 32) ^ theirs : (theirs << 32) ^ mine;
    // No device has a number this large, and SOCKET_DEV has every bit set.
    id->dev = 1ULL << 62 | six << 60 | (sending ? here << 16 | there : there << 16 | here);
    return 1;
}

// A datagram's receiver doesn't know who sent it, so local UDP is named by the port it arrives on.
static __always_inline void udp_link(__u64 port, struct file_id *id)
{
    id->ino = port;
    id->dev = 3ULL << 61;
}

struct name { __u16 family; __u16 port; __u32 v4; __u64 v6[2]; };

// Fills in `id` when a datagram from this socket goes to a program on this machine.
static __always_inline int local_datagram(struct sock *sk, struct msghdr *msg, struct file_id *id)
{
    struct name n = {};
    void *to = BPF_CORE_READ(msg, msg_name);
    if (!to) {
        if (!local_link(sk, 1, id))
            return 0;
        udp_link(bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)), id);
        return 1;
    }
    // The kernel's copy is always large enough for either kind of address.
    if (bpf_probe_read_kernel(&n, sizeof(n), to))
        return 0;
    __u32 v4 = n.family == AF_INET ? n.v4 : (__u32)(n.v6[1] >> 32);
    int mapped = n.family == AF_INET6 && !n.v6[0] && (__u32)n.v6[1] == bpf_htonl(0xffff);
    int local = n.family == AF_INET || mapped ? (v4 & 0xff) == 127 : n.family == AF_INET6 && !n.v6[0] && n.v6[1] == bpf_cpu_to_be64(1);
    if (!local)
        return 0;
    udp_link(bpf_ntohs(n.port), id);
    return 1;
}

// Tries only the rule shapes in use: exe, unit, port and protocol may each be "any".
static __always_inline int approved(struct settings *s, const struct dest *d)
{
    struct file_id exe = {};
    __u64 unit = 0;
    if (s->shapes & 0xaaaa)
        exe_id(&exe);
    if (s->shapes & 0xcccc) {
        for (int level = 1; level <= UNIT_DEPTH; level++) {
            __u64 id = bpf_get_current_ancestor_cgroup_id(level);
            if (id && bpf_map_lookup_elem(&UNITS, &id))
                unit = id;
        }
    }
    for (__u32 i = 0; i < 16; i++) {
        if (!(s->shapes & (1U << i)) || ((i & 2) && !unit))
            continue;
        struct rule_key k = { .prefix = 24 * 8 + 128 };
        if (i & 1) {
            k.exe_dev = exe.dev;
            k.exe_ino = exe.ino;
        }
        if (i & 2)
            k.unit = unit;
        if (i & 4)
            k.port = d->port;
        if (i & 8)
            k.proto = d->proto;
        __builtin_memcpy(k.addr, d->addr, 16);
        if (bpf_map_lookup_elem(&RULES, &k))
            return 1;
    }
    return 0;
}

struct wait { struct dest dest; __u64 until; __u64 ok; };

// One look at the rules. Ends the wait once the address is approved or the time is up.
static long wait_step(__u32 i, void *ctx)
{
    struct wait *w = ctx;
    struct settings *s = settings();
    if (!s)
        return 1;
    if (approved(s, &w->dest)) {
        w->ok = 1;
        return 1;
    }
    return bpf_ktime_get_ns() > w->until;
}

// Called for a destination without a rule. Returns 1 if this process was just told an address by a name server and
// the agent, which heard the same answer, approves it within a few milliseconds.
static __always_inline int late_answer(__u32 pid, const struct dest *d)
{
    if (!can_wait)
        return 0;
    __u64 *at = bpf_map_lookup_elem(&ANSWERED, &pid), now = bpf_ktime_get_ns();
    if (!at || now - *at > ANSWER_FRESH)
        return 0;
    struct wait w = { .dest = *d, .until = now + ANSWER_WAIT };
    bpf_loop(ANSWER_TRIES, wait_step, &w, 0);
    return w.ok;
}

static __always_inline int same_dest(const struct dest *a, const struct dest *b)
{
    const __u32 *x = (const void *)a, *y = (const void *)b;
    return x[0] == y[0] && x[1] == y[1] && x[2] == y[2] && x[3] == y[3] && x[4] == y[4];
}

// Remembers who opened this socket, so `count_upload` can add its bytes to the right total.
static __always_inline void track_upload(__u64 cookie, const struct dest *d, __u32 pid, __u32 ok)
{
    __u32 zero = 0;
    // UDP sockets come through here for every datagram.
    struct flow *known = bpf_map_lookup_elem(&FLOWS, &cookie);
    struct upload *u = known && same_dest(&known->dest, d) ? bpf_map_lookup_elem(&UPLOADS, known) : 0;
    if (u) {
        u->approved = ok;
        return;
    }
    struct flow f = { .cgroup = bpf_get_current_cgroup_id(), .dest = *d };
    exe_id(&f.exe);
    bpf_map_update_elem(&FLOWS, &cookie, &f, BPF_ANY);
    u = bpf_map_lookup_elem(&UPLOADS, &f);
    if (u) {
        u->pid = pid;
        u->approved = ok;
        return;
    }
    u = bpf_map_lookup_elem(&UPLOAD_SCRATCH, &zero);
    if (!u)
        return;
    __builtin_memset(u, 0, sizeof(*u));
    u->pid = pid;
    u->approved = ok;
    u->dest = *d;
    struct proc_info *p = bpf_map_lookup_elem(&PROCS, &pid);
    if (p)
        u->proc = *p;
    bpf_map_update_elem(&UPLOADS, &f, u, BPF_NOEXIST);
}

static __always_inline void count_upload(struct __sk_buff *skb, __u64 cookie)
{
    if (skb->len <= SMALL_PACKET || skb->ifindex == LOOPBACK)
        return;
    struct flow *f = bpf_map_lookup_elem(&FLOWS, &cookie);
    struct upload *u = f ? bpf_map_lookup_elem(&UPLOADS, f) : 0;
    if (u)
        __sync_fetch_and_add(&u->bytes, skb->len);
}

static __always_inline int must_approve(struct settings *s, __u64 taint)
{
    return s->mode >= ENFORCE || (s->mode == GUARD && taint);
}

// Returns 1 to allow, 0 to deny with EPERM.
static __always_inline int decide(struct bpf_sock_addr *ctx, struct dest *d, __u8 kind)
{
    struct settings *s = settings();
    if (!s)
        return 1;
    d->port = bpf_ntohs((__u16)ctx->user_port);
    d->proto = ctx->protocol;
    __u32 pid = tgid();
    __u64 taint = taint_now(pid), cookie = bpf_get_socket_cookie(ctx);
    struct outbound o = { .approved = is_agent(pid) || approved(s, d) };
    int deny = !o.approved && must_approve(s, taint);
    if (deny && late_answer(pid, d)) {
        o.approved = 1;
        deny = 0;
    }
    // Connecting a UDP socket sends nothing. Programs do it to find out which address they could
    // reach, and refusing would make them pick a worse one. `refuse_udp` judges what is sent.
    int quiet = kind == CONNECT && d->proto == IPPROTO_UDP;
    __u8 one = 1;
    if (quiet && deny) {
        bpf_map_update_elem(&OUTBOUND, &cookie, &o, BPF_ANY);
        bpf_map_update_elem(&BLOCKED, &cookie, &one, BPF_ANY);
        return 1;
    }
    // Never for TCP: it would let data that a block is holding back leave.
    if (quiet)
        bpf_map_delete_elem(&BLOCKED, &cookie);
    if (!deny) {
        bpf_map_update_elem(&OUTBOUND, &cookie, &o, BPF_ANY);
        track_upload(cookie, d, pid, o.approved);
    }
    if (!deny && d->port == DNS_PORT)
        bpf_map_update_elem(&DNS_SOCKETS, &cookie, &pid, BPF_ANY);
    if (!quiet && (!o.approved || taint))
        emit(kind, deny, o.approved, taint, 0, 0, d);
    return !deny;
}

static __always_inline int v4(struct bpf_sock_addr *ctx, __u8 kind)
{
    struct dest d = {};
    __u32 ip = ctx->user_ip4;
    d.addr[10] = d.addr[11] = 0xff;
    __builtin_memcpy(&d.addr[12], &ip, 4);
    return decide(ctx, &d, kind);
}

static __always_inline int v6(struct bpf_sock_addr *ctx, __u8 kind)
{
    struct dest d = {};
    __u32 ip[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
    __builtin_memcpy(d.addr, ip, 16);
    return decide(ctx, &d, kind);
}

SEC("cgroup/connect4") int on_connect4(struct bpf_sock_addr *ctx) { return v4(ctx, CONNECT); }
SEC("cgroup/connect6") int on_connect6(struct bpf_sock_addr *ctx) { return v6(ctx, CONNECT); }
SEC("cgroup/sendmsg4") int on_sendmsg4(struct bpf_sock_addr *ctx) { return v4(ctx, DATAGRAM); }
SEC("cgroup/sendmsg6") int on_sendmsg6(struct bpf_sock_addr *ctx) { return v6(ctx, DATAGRAM); }

// Raw and packet sockets can build traffic that never reaches the hooks above.
static __always_inline int refuse_socket(__u8 kind)
{
    struct settings *s = settings();
    if (!s)
        return 0;
    __u64 taint = taint_now(tgid());
    struct file_id exe = {};
    exe_id(&exe);
    if (!taint && bpf_map_lookup_elem(&PACKET_OK, &exe))
        return 0;
    // Recorded even when allowed, so the owner knows before switching to Enforce.
    int deny = must_approve(s, taint);
    emit(kind, deny, 0, taint, 0, 0, 0);
    return deny;
}

SEC("cgroup/sock_create") int on_sock_create(struct bpf_sock *sk)
{
    return sk->type != SOCK_RAW || !refuse_socket(RAW_SOCKET);
}

SEC("lsm/socket_create") int BPF_PROG(on_packet_lsm, int family, int type, int protocol, int kern, int ret)
{
    if (ret || kern || (family != AF_PACKET && family != AF_XDP))
        return ret;
    return refuse_socket(PACKET_SOCKET) ? -EPERM : 0;
}

// Without BPF LSM the call can't be refused, so end the process before it gets the socket.
SEC("fentry/security_socket_create") int BPF_PROG(on_packet_kill, int family, int type, int protocol, int kern)
{
    if (!kern && (family == AF_PACKET || family == AF_XDP) && refuse_socket(PACKET_SOCKET))
        bpf_send_signal(SIGKILL);
    return 0;
}

// Judges a send on a connected UDP socket. Other datagrams name their destination, so `decide` sees them.
static __always_inline int refuse_udp(struct settings *s, struct sock *sk, struct msghdr *msg, __u32 pid, __u64 taint)
{
    struct dest d = { .port = bpf_ntohs(sk->__sk_common.skc_dport), .proto = IPPROTO_UDP };
    if (!d.port || BPF_CORE_READ(msg, msg_name))
        return 0;
    __u64 cookie = bpf_get_socket_cookie(sk);
    struct outbound *o = bpf_map_lookup_elem(&OUTBOUND, &cookie);
    if (o && o->approved && !taint)
        return 0;
    if (sk->__sk_common.skc_family == AF_INET) {
        __u32 ip = sk->__sk_common.skc_daddr;
        d.addr[10] = d.addr[11] = 0xff;
        __builtin_memcpy(&d.addr[12], &ip, 4);
    } else {
        BPF_CORE_READ_INTO(&d.addr, sk, __sk_common.skc_v6_daddr);
    }
    // Asked again, because the rules may have changed since it connected.
    int ok = (o && o->approved) || is_agent(pid) || approved(s, &d);
    int deny = !ok && must_approve(s, taint);
    if (deny) {
        __u8 one = 1;
        bpf_map_update_elem(&BLOCKED, &cookie, &one, BPF_ANY);
    } else if (ok && o && !o->approved) {
        o->approved = 1;
        bpf_map_delete_elem(&BLOCKED, &cookie);
    }
    if (!ok || taint)
        emit(DATAGRAM, deny, ok, taint, 0, 0, &d);
    return deny;
}

// Also covers a connection opened before the secret was read, or inherited from a parent.
// Returns 1 when this send must not happen.
static __always_inline int refuse_send(struct socket *sock, struct msghdr *msg, int size)
{
    __u32 pid = tgid();
    __u64 taint = taint_now(pid);
    struct settings *s = settings();
    struct sock *sk = sock->sk;
    if (!s || size < 0 || !sk)
        return 0;
    __u16 family = sk->__sk_common.skc_family;
    if ((family == AF_INET || family == AF_INET6) && sk->sk_protocol == IPPROTO_UDP && refuse_udp(s, sk, msg, pid, taint))
        return 1;
    if (!taint || !size)
        return 0;
    if (family == AF_UNIX) {
        struct unix_sock *u = (void *)sk;
        struct file_id id = { .ino = (__u64)BPF_CORE_READ(u, peer), .dev = SOCKET_DEV };
        if (id.ino)
            tell(&id, taint);
        return 0;
    }
    struct file_id link = {};
    if (sk->sk_protocol == IPPROTO_UDP ? local_datagram(sk, msg, &link) : local_link(sk, 1, &link))
        tell(&link, taint);
    __u64 cookie = bpf_get_socket_cookie(sock->sk);
    struct outbound *o = bpf_map_lookup_elem(&OUTBOUND, &cookie);
    if (!o)
        return 0;
    if (!o->approved && s->mode != LEARN) {
        if (!o->told) {
            o->told = 1;
            emit(SEND_BLOCKED, 1, 0, taint, 0, size, 0);
        }
        return 1;
    }
    // Report at 1 byte, then each time the total doubles.
    __u64 before = o->bytes, after = before + size;
    o->bytes = after;
    if (!before || (before ^ after) > before) {
        emit(SEND, 0, o->approved, taint, 0, after - o->reported, 0);
        o->reported = after;
    }
    return 0;
}

SEC("lsm/socket_sendmsg") int BPF_PROG(on_send_lsm, struct socket *sock, struct msghdr *msg, int size, int ret)
{
    if (ret)
        return ret;
    return refuse_send(sock, msg, size) ? -EPERM : 0;
}

// Without BPF LSM the data is queued but every packet is dropped. It stays queued
// until the connection times out, so the block must not be lifted before then.
SEC("fentry/security_socket_sendmsg") int BPF_PROG(on_send_drop, struct socket *sock, struct msghdr *msg, int size)
{
    if (refuse_send(sock, msg, size)) {
        __u64 cookie = bpf_get_socket_cookie(sock->sk);
        __u8 one = 1;
        bpf_map_update_elem(&BLOCKED, &cookie, &one, BPF_ANY);
    }
    return 0;
}

// Before Linux 6.5, `sendfile` and `splice` reach the network without asking `security_socket_sendmsg`.
// Nothing can refuse them here, so what they queue is dropped, with or without BPF LSM.
static __always_inline int drop_pages(struct socket *sock, __u64 size)
{
    if (refuse_send(sock, 0, (int)size)) {
        __u64 cookie = bpf_get_socket_cookie(sock->sk);
        __u8 one = 1;
        bpf_map_update_elem(&BLOCKED, &cookie, &one, BPF_ANY);
    }
    return 0;
}

SEC("fentry/inet_sendpage") int BPF_PROG(on_pages, struct socket *sock, void *page, int offset, __u64 size)
{
    return drop_pages(sock, size);
}

SEC("fentry/unix_stream_sendpage") int BPF_PROG(on_local_pages, struct socket *sock, void *page, int offset, __u64 size)
{
    return drop_pages(sock, size);
}

static __always_inline void hear_socket(struct sock *sk)
{
    struct file_id id = { .ino = (__u64)sk, .dev = SOCKET_DEV };
    if (!sk)
        return;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_UNIX && BPF_CORE_READ(sk, sk_protocol) == IPPROTO_UDP)
        udp_link(BPF_CORE_READ(sk, __sk_common.skc_num), &id);
    else if (family != AF_UNIX && !local_link(sk, 0, &id))
        return;
    hear(&id);
}

SEC("fentry/security_socket_recvmsg") int BPF_PROG(on_socket_read, struct socket *sock)
{
    hear_socket(sock->sk);
    return 0;
}

// The next socket at this address is a different one.
SEC("fentry/security_sk_free") int BPF_PROG(on_socket_free, struct sock *sk)
{
    struct file_id id = { .ino = (__u64)sk, .dev = SOCKET_DEV };
    // The same ports can be used again by another pair of programs.
    if (sk->__sk_common.skc_family == AF_UNIX || local_link(sk, 1, &id))
        bpf_map_delete_elem(&CHANNELS, &id);
    return 0;
}

static __always_inline int may_leave(struct __sk_buff *skb, __u64 cookie)
{
    if (bpf_map_lookup_elem(&BLOCKED, &cookie) || !watch_dns(skb, cookie, 1))
        return 0;
    struct settings *s = settings();
    if (!s || s->mode != ISOLATE || skb->ifindex == LOOPBACK)
        return 1;
    struct outbound *o = bpf_map_lookup_elem(&OUTBOUND, &cookie);
    if (o && o->approved)
        return 1;
    __u16 port = skb->local_port;
    return !o && bpf_map_lookup_elem(&MANAGE, &port) != 0;
}

SEC("cgroup_skb/egress") int on_egress(struct __sk_buff *skb)
{
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!may_leave(skb, cookie))
        return 0;
    count_upload(skb, cookie);
    return 1;
}
