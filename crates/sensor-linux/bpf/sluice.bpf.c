// SPDX-License-Identifier: GPL-2.0
// Marks processes that read watched files and decides on outbound traffic.
// All decisions happen here, so they hold even if the agent is slow or dead.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_PACKET 17
#define AF_XDP 44
#define SOCK_RAW 3
#define EPERM 1
#define SIGKILL 9
#define MAY_WRITE 2
#define MAY_READ 4
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFIFO 0010000
#define S_IFSOCK 0140000
#define FMODE_READ 1
#define FMODE_WRITE 2
#define PIDTYPE_SID 3
// Not a device number, so local sockets can share a map with pipes.
#define SOCKET_DEV (~0ULL)
#define PATH_LEN 256
#define TEXT_LEN 128
#define DNS_PORT 53
#define DNS_LEN 1024
#define DNS_BURST 2000
#define DNS_WINDOW (SECOND / 10)
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define SECOND 1000000000ULL
#define COPY_WINDOW (600 * SECOND)
#define EVENTS_PER_SECOND 200
// Packets this small are mostly acknowledgements of a download.
#define SMALL_PACKET 100
#define LOOPBACK 1
#define PROC_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define CGROUP2_MAGIC 0x63677270

enum mode { LEARN = 0, GUARD = 1, ENFORCE = 2, ISOLATE = 3 };
enum kind { SECRET_READ = 1, COPY_READ, CONNECT, DATAGRAM, RAW_SOCKET, PACKET_SOCKET, SEND, SEND_BLOCKED, DNS_QUERY, DNS_ANSWER };

// Only the kernel fields used here. CO-RE fixes the offsets at load time.
#define CORE __attribute__((preserve_access_index))
struct path {} CORE;
struct super_block { __u32 s_dev; unsigned long s_magic; } CORE;
struct inode { __u16 i_mode; unsigned long i_ino; struct super_block *i_sb; } CORE;
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; void *private_data; } CORE;
struct mm_struct { struct file *exe_file; unsigned long arg_start; unsigned long arg_end; } CORE;
struct upid { int nr; } CORE;
struct pid { struct upid numbers[1]; } CORE;
struct signal_struct { struct pid *pids[4]; } CORE;
struct task_struct { int pid; int tgid; struct mm_struct *mm; struct task_struct *real_parent; struct signal_struct *signal; } CORE;
struct linux_binprm { const char *filename; } CORE;
struct in6_addr { __u8 bytes[16]; };
struct sock_common { unsigned short skc_family; __u32 skc_daddr; __u32 skc_rcv_saddr; __u16 skc_dport; __u16 skc_num; struct in6_addr skc_v6_daddr; struct in6_addr skc_v6_rcv_saddr; } CORE;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; } CORE;
struct msghdr { void *msg_name; } CORE;
struct unix_sock { struct sock *peer; } CORE;
struct socket { struct sock *sk; } CORE;

struct file_id { __u64 ino; __u64 dev; };
struct taint { __u64 id; };
struct copy { __u64 taint; __u64 ns; };
struct channel { __u64 taint, ns, cgroup; __u32 session, pad; };
struct watch { __u32 file; __u32 group; };
struct reader { struct file_id exe; __u64 group; };
struct outbound { __u64 bytes; __u64 reported; __u32 approved; __u32 told; };
struct proc_info { char exe[TEXT_LEN]; char args[TEXT_LEN]; };
struct settings { __u32 mode; __u32 shapes; };
struct budget_key { __u32 pid; __u32 kind; };
struct budget { __u64 since; __u64 used; };
struct dest { __u8 addr[16]; __u16 port; __u8 proto; __u8 pad; };
struct flow { struct file_id exe; __u64 cgroup; struct dest dest; __u32 pad; };
struct upload { __u64 bytes; __u32 pid, approved; struct dest dest; __u32 pad; struct proc_info proc; };
struct recent { struct dest dest; __u32 pid; __u32 what; };
struct rule_key {
    __u32 prefix;
    __u32 exe_dev;
    __u64 exe_ino;
    __u64 unit;
    __u16 port;
    __u8 proto;
    __u8 pad;
    __u8 addr[16];
    __u32 tail;
} __attribute__((packed));
struct event {
    __u64 ns, taint, bytes, cgroup;
    __u32 pid, uid, ppid, file;
    __u8 kind, denied, approved, pad;
    struct dest dest;
    char comm[16];
    struct proc_info proc;
};

struct dns_event {
    __u64 taint;
    __u32 pid, len;
    __u8 query, tcp, pad[2];
    __u8 server[16];
    struct proc_info proc;
    __u8 data[DNS_LEN];
    __u32 tail;
};

#define MAP(name, kind, entries, k, v) \
    struct { __uint(type, kind); __uint(max_entries, entries); __type(key, k); __type(value, v); } name SEC(".maps")
// Pinned maps keep their contents across agent restarts.
#define KEPT(name, kind, entries, k, v) \
    struct { __uint(type, kind); __uint(max_entries, entries); __type(key, k); __type(value, v); __uint(pinning, LIBBPF_PIN_BY_NAME); } name SEC(".maps")

MAP(SETTINGS, BPF_MAP_TYPE_ARRAY, 1, __u32, struct settings);
MAP(UNITS, BPF_MAP_TYPE_HASH, 1024, __u64, __u8);
MAP(WATCH_PATH, BPF_MAP_TYPE_HASH, 8192, char[PATH_LEN], struct watch);
MAP(WATCH_FILE, BPF_MAP_TYPE_HASH, 8192, struct file_id, struct watch);
MAP(READERS, BPF_MAP_TYPE_HASH, 4096, struct reader, __u8);
MAP(PACKET_OK, BPF_MAP_TYPE_HASH, 256, struct file_id, __u8);
MAP(MANAGE, BPF_MAP_TYPE_HASH, 64, __u16, __u8);
MAP(PROBE, BPF_MAP_TYPE_HASH, 64, __u32, struct file_id);
MAP(PROCS, BPF_MAP_TYPE_LRU_HASH, 32768, __u32, struct proc_info);
// The pipe or local socket each process last read from.
MAP(HEARD, BPF_MAP_TYPE_LRU_HASH, 32768, __u32, struct file_id);
MAP(RECENT, BPF_MAP_TYPE_LRU_HASH, 16384, struct recent, __u64);
MAP(DNS_SOCKETS, BPF_MAP_TYPE_LRU_HASH, 16384, __u64, __u32);
MAP(DNS_RATE, BPF_MAP_TYPE_LRU_HASH, 4096, __u64, struct budget);
MAP(DNS_STOP, BPF_MAP_TYPE_LRU_HASH, 1024, __u64, __u8);
MAP(LOST, BPF_MAP_TYPE_ARRAY, 3, __u32, __u64);
MAP(BUDGET, BPF_MAP_TYPE_LRU_HASH, 8192, struct budget_key, struct budget);
MAP(SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 2, __u32, char[PATH_LEN]);
MAP(PROC_SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct proc_info);
MAP(UPLOAD_SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct upload);
// Kept so that hooks left by an old agent recognise the new one during a restart.
KEPT(AGENTS, BPF_MAP_TYPE_HASH, 16, __u32, __u8);
KEPT(TAINTED, BPF_MAP_TYPE_LRU_HASH, 65536, __u32, struct taint);
KEPT(COPIES, BPF_MAP_TYPE_LRU_HASH, 16384, struct file_id, struct copy);
KEPT(CHANNELS, BPF_MAP_TYPE_LRU_HASH, 16384, struct file_id, struct channel);
KEPT(OUTBOUND, BPF_MAP_TYPE_LRU_HASH, 65536, __u64, struct outbound);
KEPT(FLOWS, BPF_MAP_TYPE_LRU_HASH, 16384, __u64, struct flow);
KEPT(UPLOADS, BPF_MAP_TYPE_LRU_HASH, 4096, struct flow, struct upload);
KEPT(BLOCKED, BPF_MAP_TYPE_LRU_HASH, 16384, __u64, __u8);
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct rule_key);
    __type(value, __u8);
} RULES SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } URGENT SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } ROUTINE SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 21); } DNS SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 16); } STARTED SEC(".maps");

static __always_inline struct settings *settings(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&SETTINGS, &zero);
}

static __always_inline __u32 tgid(void) { return bpf_get_current_pid_tgid() >> 32; }

static __always_inline int is_agent(__u32 pid) { return bpf_map_lookup_elem(&AGENTS, &pid) != 0; }

static __always_inline void count_lost(__u32 which)
{
    __u64 *lost = bpf_map_lookup_elem(&LOST, &which);
    if (lost)
        __sync_fetch_and_add(lost, 1);
}

// Stops one process from filling the queue and hiding another's theft.
static __always_inline int over_budget(__u32 pid, __u32 kind, __u64 now)
{
    struct budget_key k = { .pid = pid, .kind = kind };
    struct budget *b = bpf_map_lookup_elem(&BUDGET, &k);
    if (!b || now - b->since > SECOND) {
        struct budget fresh = { .since = now, .used = 1 };
        bpf_map_update_elem(&BUDGET, &k, &fresh, BPF_ANY);
        return 0;
    }
    return __sync_fetch_and_add(&b->used, 1) >= EVENTS_PER_SECOND;
}

static __always_inline void exe_id(struct file_id *id)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
    id->ino = BPF_CORE_READ(inode, i_ino);
    id->dev = BPF_CORE_READ(inode, i_sb, s_dev);
}

static __always_inline void emit(__u8 kind, __u8 denied, __u8 approved, __u64 taint, __u32 file, __u64 bytes, const struct dest *d)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 pid = tgid(), urgent = taint != 0 || kind == PACKET_SOCKET;
    // One event per second for the same process, destination and outcome.
    if (d) {
        struct recent r = { .dest = *d, .pid = pid, .what = kind | denied << 8 };
        __u64 *last = kind == SEND ? 0 : bpf_map_lookup_elem(&RECENT, &r);
        if (last && now - *last < SECOND)
            return;
        bpf_map_update_elem(&RECENT, &r, &now, BPF_ANY);
    }
    if (over_budget(pid, kind, now)) {
        count_lost(2);
        return;
    }
    struct event *e;
    if (urgent)
        e = bpf_ringbuf_reserve(&URGENT, sizeof(*e), 0);
    else
        e = bpf_ringbuf_reserve(&ROUTINE, sizeof(*e), 0);
    if (!e) {
        count_lost(urgent);
        return;
    }
    __builtin_memset(e, 0, sizeof(*e));
    struct task_struct *task = (void *)bpf_get_current_task();
    e->ns = now;
    e->taint = taint;
    e->bytes = bytes;
    e->cgroup = bpf_get_current_cgroup_id();
    e->pid = pid;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->file = file;
    e->kind = kind;
    e->denied = denied;
    e->approved = approved;
    if (d)
        e->dest = *d;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    struct proc_info *p = bpf_map_lookup_elem(&PROCS, &pid);
    if (p)
        e->proc = *p;
    bpf_ringbuf_submit(e, 0);
}

static __always_inline __u64 taint_of(__u32 pid)
{
    struct taint *t = bpf_map_lookup_elem(&TAINTED, &pid);
    return t ? t->id : 0;
}

static __always_inline __u32 session(void)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    return BPF_CORE_READ(task, signal, pids[PIDTYPE_SID], numbers[0].nr);
}

// Marks this process if it may have received a secret through `id`. Readers elsewhere, such as
// log collectors, aren't marked: they read from everyone and would soon all be blocked.
static __always_inline __u64 check_channel(__u32 pid, const struct file_id *id)
{
    struct channel *c = bpf_map_lookup_elem(&CHANNELS, id);
    if (!c || bpf_ktime_get_ns() - c->ns > COPY_WINDOW)
        return 0;
    int same_group = bpf_get_current_ancestor_cgroup_id(1) && bpf_get_current_cgroup_id() == c->cgroup;
    if (!same_group && session() != c->session)
        return 0;
    struct taint t = { .id = c->taint };
    bpf_map_update_elem(&TAINTED, &pid, &t, BPF_ANY);
    emit(COPY_READ, 0, 0, t.id, 0, 0, 0);
    return t.id;
}

// A read is seen before it waits for data, so what arrived is judged at the next step instead:
// another read, a connection, a send, a write or a new child.
static __always_inline __u64 taint_now(__u32 pid)
{
    __u64 taint = taint_of(pid);
    struct file_id *id = taint ? 0 : bpf_map_lookup_elem(&HEARD, &pid);
    return id ? check_channel(pid, id) : taint;
}

static __always_inline void hear(const struct file_id *id)
{
    __u32 pid = tgid();
    if (taint_now(pid) || is_agent(pid) || check_channel(pid, id))
        return;
    struct file_id *last = bpf_map_lookup_elem(&HEARD, &pid);
    if (!last || last->ino != id->ino || last->dev != id->dev)
        bpf_map_update_elem(&HEARD, &pid, id, BPF_ANY);
}

static __always_inline void tell(const struct file_id *id, __u64 taint)
{
    struct channel c = { .taint = taint, .ns = bpf_ktime_get_ns(), .cgroup = bpf_get_current_cgroup_id(), .session = session() };
    bpf_map_update_elem(&CHANNELS, id, &c, BPF_ANY);
}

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
        for (int level = 1; level < 6; level++) {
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

// Caps what a marked process can look up before the agent has had time to judge it.
static __always_inline int dns_burst(__u64 taint, __u32 size)
{
    __u64 now = bpf_ktime_get_ns();
    struct budget *b = bpf_map_lookup_elem(&DNS_RATE, &taint);
    if (!b || now - b->since > DNS_WINDOW) {
        struct budget fresh = { .since = now, .used = size };
        bpf_map_update_elem(&DNS_RATE, &taint, &fresh, BPF_ANY);
        return 0;
    }
    return __sync_fetch_and_add(&b->used, size) + size > DNS_BURST;
}

// Copies a name lookup or its answer to the agent. Returns 0 when it must not be sent.
static __always_inline int watch_dns(struct __sk_buff *skb, __u64 cookie, int query)
{
    __u32 *owner = bpf_map_lookup_elem(&DNS_SOCKETS, &cookie);
    if (!owner)
        return 1;
    __u32 pid = *owner, off;
    __u8 first = 0, proto = 0, words = 0;
    __u16 ports[2];
    if (bpf_skb_load_bytes(skb, 0, &first, 1))
        return 1;
    int v4 = first >> 4 == 4;
    off = v4 ? (first & 15) * 4 : 40;
    if (bpf_skb_load_bytes(skb, v4 ? 9 : 6, &proto, 1) || bpf_skb_load_bytes(skb, off, ports, 4))
        return 1;
    if (bpf_ntohs(ports[query]) != DNS_PORT)
        return 1;
    __u32 head = 8;
    if (proto == IPPROTO_TCP) {
        if (bpf_skb_load_bytes(skb, off + 12, &words, 1))
            return 1;
        head = (words >> 4) * 4;
    } else if (proto != IPPROTO_UDP) {
        return 1;
    }
    off += head;
    if (skb->len <= off)
        return 1;
    __u64 taint = taint_of(pid);
    struct settings *s = settings();
    // A marked process may only send lookups that the agent gets to see.
    int strict = query && taint && s && s->mode != LEARN;
    if (strict && (bpf_map_lookup_elem(&DNS_STOP, &taint) || dns_burst(taint, skb->len - off)))
        return 0;
    if (over_budget(pid, query ? DNS_QUERY : DNS_ANSWER, bpf_ktime_get_ns())) {
        count_lost(2);
        return !strict;
    }
    __u64 len = skb->len - off;
    if (len > DNS_LEN)
        len = DNS_LEN;
    // Older verifiers (seen on 5.15 and 6.1) learn nothing from `len != 0`, but do follow a range. The `asm` stops the compiler
    // from dropping the check, which it knows is always true.
    __u64 last = len - 1;
    asm volatile("" : "+r"(last));
    if (last >= DNS_LEN)
        return 1;
    len = last + 1;
    struct dns_event *e = bpf_ringbuf_reserve(&DNS, sizeof(*e), 0);
    if (!e) {
        count_lost(taint != 0);
        return !strict;
    }
    __builtin_memset(e, 0, sizeof(*e) - DNS_LEN - sizeof(e->tail));
    e->tail = 0;
    e->taint = taint;
    e->pid = pid;
    e->len = len;
    e->query = query;
    e->tcp = proto == IPPROTO_TCP;
    if (v4) {
        e->server[10] = e->server[11] = 0xff;
        bpf_skb_load_bytes(skb, query ? 16 : 12, &e->server[12], 4);
    } else {
        bpf_skb_load_bytes(skb, query ? 24 : 8, e->server, 16);
    }
    struct proc_info *p = bpf_map_lookup_elem(&PROCS, &pid);
    if (p)
        e->proc = *p;
    if (bpf_skb_load_bytes(skb, off, e->data, len)) {
        bpf_ringbuf_discard(e, 0);
        return 1;
    }
    bpf_ringbuf_submit(e, 0);
    return 1;
}

SEC("cgroup_skb/ingress") int on_ingress(struct __sk_buff *skb)
{
    watch_dns(skb, bpf_get_socket_cookie(skb), 0);
    return 1;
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

static __always_inline void file_id(struct file *file, struct file_id *id)
{
    id->ino = BPF_CORE_READ(file, f_inode, i_ino);
    id->dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
}

SEC("fentry/security_file_open") int BPF_PROG(on_file_open, struct file *file)
{
    __u32 zero = 0, one = 1, pid = tgid();
    struct file_id id = {};
    file_id(file, &id);
    if (is_agent(pid)) {
        // The agent asks "what does the kernel call this file?" by opening it.
        __u32 tid = (__u32)bpf_get_current_pid_tgid();
        bpf_map_update_elem(&PROBE, &tid, &id, BPF_NOEXIST);
        return 0;
    }
    struct watch *w = bpf_map_lookup_elem(&WATCH_FILE, &id);
    if (!w) {
        char *buf = bpf_map_lookup_elem(&SCRATCH, &zero);
        char *key = bpf_map_lookup_elem(&SCRATCH, &one);
        if (!buf || !key)
            return 0;
        if (bpf_d_path(&file->f_path, buf, PATH_LEN) > 0) {
            // bpf_d_path leaves junk after the terminator.
            __builtin_memset(key, 0, PATH_LEN);
            bpf_probe_read_kernel_str(key, PATH_LEN, buf);
            w = bpf_map_lookup_elem(&WATCH_PATH, key);
        }
    }
    __u64 now = bpf_ktime_get_ns(), taint = taint_now(pid);
    if (w) {
        struct reader r = { .group = w->group };
        exe_id(&r.exe);
        if (bpf_map_lookup_elem(&READERS, &r))
            return 0;
        struct taint t = { .id = taint ? taint : now };
        bpf_map_update_elem(&TAINTED, &pid, &t, BPF_ANY);
        emit(SECRET_READ, 0, 0, t.id, w->file, 0, 0);
        return 0;
    }
    struct copy *c = taint ? 0 : bpf_map_lookup_elem(&COPIES, &id);
    if (c && now - c->ns < COPY_WINDOW) {
        struct taint t = { .id = c->taint };
        bpf_map_update_elem(&TAINTED, &pid, &t, BPF_ANY);
        emit(COPY_READ, 0, 0, t.id, 0, 0, 0);
    }
    return 0;
}

// A marked process writing a regular file or a pipe marks it for ten minutes.
SEC("fentry/security_file_permission") int BPF_PROG(on_file_use, struct file *file, int mask)
{
    __u32 type = file->f_inode->i_mode & S_IFMT;
    struct file_id id = {};
    if (type == S_IFIFO && mask & MAY_READ) {
        file_id(file, &id);
        hear(&id);
        return 0;
    }
    if (type == S_IFSOCK && mask & MAY_READ) {
        // `splice` reads a socket without asking `security_socket_recvmsg`.
        struct socket *sock = BPF_CORE_READ(file, private_data);
        hear_socket(BPF_CORE_READ(sock, sk));
        return 0;
    }
    if (!(mask & MAY_WRITE) || (type != S_IFREG && type != S_IFIFO))
        return 0;
    __u64 taint = taint_now(tgid());
    if (!taint)
        return 0;
    // Files in /proc, /sys and cgroups are controls, not places to keep a copy.
    unsigned long fs = BPF_CORE_READ(file, f_inode, i_sb, s_magic);
    if (fs == PROC_MAGIC || fs == SYSFS_MAGIC || fs == CGROUP2_MAGIC)
        return 0;
    file_id(file, &id);
    if (type == S_IFIFO) {
        tell(&id, taint);
        return 0;
    }
    struct copy c = { .taint = taint, .ns = bpf_ktime_get_ns() };
    bpf_map_update_elem(&COPIES, &id, &c, BPF_ANY);
    return 0;
}

// `splice`, `tee` and `vmsplice` use pipes without asking `security_file_permission`.
SEC("fentry/get_pipe_info") int BPF_PROG(on_splice, struct file *file)
{
    struct file_id id = {};
    unsigned int mode = BPF_CORE_READ(file, f_mode);
    if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFIFO)
        return 0;
    file_id(file, &id);
    __u64 taint = mode & FMODE_WRITE ? taint_now(tgid()) : 0;
    if (taint)
        tell(&id, taint);
    else if (mode & FMODE_READ)
        hear(&id);
    return 0;
}

// A service or container is starting. It needs its rules before its first connection.
SEC("tp_btf/cgroup_mkdir") int BPF_PROG(on_group_start)
{
    __u64 *e = bpf_ringbuf_reserve(&STARTED, sizeof(*e), 0);
    // If this is full, the agent already knows.
    if (e) {
        *e = 0;
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}

SEC("tp_btf/sched_process_fork") int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 from = BPF_CORE_READ(parent, tgid), to = BPF_CORE_READ(child, tgid);
    if (from == to)
        return 0;
    __u64 id = taint_now(from);
    if (id) {
        struct taint t = { .id = id };
        bpf_map_update_elem(&TAINTED, &to, &t, BPF_ANY);
    }
    struct proc_info *p = bpf_map_lookup_elem(&PROCS, &from);
    if (p)
        bpf_map_update_elem(&PROCS, &to, p, BPF_ANY);
    return 0;
}

SEC("tp_btf/sched_process_exec") int BPF_PROG(on_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm)
{
    __u32 zero = 0, pid = tgid();
    struct proc_info *p = bpf_map_lookup_elem(&PROC_SCRATCH, &zero);
    if (!p)
        return 0;
    __builtin_memset(p, 0, sizeof(*p));
    bpf_probe_read_kernel_str(p->exe, TEXT_LEN, BPF_CORE_READ(bprm, filename));
    unsigned long start = BPF_CORE_READ(task, mm, arg_start), end = BPF_CORE_READ(task, mm, arg_end);
    unsigned long len = end - start;
    if (len > TEXT_LEN - 1)
        len = TEXT_LEN - 1;
    bpf_probe_read_user(p->args, len & (TEXT_LEN - 1), (void *)start);
    bpf_map_update_elem(&PROCS, &pid, p, BPF_ANY);
    return 0;
}

SEC("tp_btf/sched_process_exit") int BPF_PROG(on_exit, struct task_struct *task)
{
    __u32 pid = BPF_CORE_READ(task, pid), group = BPF_CORE_READ(task, tgid);
    if (pid == group) {
        bpf_map_delete_elem(&TAINTED, &group);
        bpf_map_delete_elem(&PROCS, &group);
        bpf_map_delete_elem(&HEARD, &group);
        bpf_map_delete_elem(&AGENTS, &group);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
