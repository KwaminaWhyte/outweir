// SPDX-License-Identifier: GPL-2.0
// Name lookups: copied to the agent, and limited for marked processes.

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
    if (!query) {
        __u64 at = bpf_ktime_get_ns();
        bpf_map_update_elem(&ANSWERED, &pid, &at, BPF_ANY);
    }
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
