// SPDX-License-Identifier: GPL-2.0
// M0 spike: mark processes that read watched files, then decide on their
// outbound connections inside the kernel.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_INET 2
#define AF_INET6 10
#define SOCK_RAW 3
#define PATH_LEN 256

enum mode { LEARN = 0, TAINT = 1, ENFORCE = 2 };
enum kind { SECRET_READ = 1, CONNECT = 2, DATAGRAM = 3, RAW_SOCKET = 4 };

// Only the fields used here. CO-RE fixes the offsets for the running kernel.
struct path {} __attribute__((preserve_access_index));
struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct file {
    struct path f_path;
    struct inode *f_inode;
} __attribute__((preserve_access_index));
struct task_struct { int pid; int tgid; } __attribute__((preserve_access_index));

struct dest { __u8 addr[16]; __u16 port; __u16 pad; };
struct inode_key { __u64 ino; __u64 dev; };
struct event {
    __u64 ns;
    __u32 pid;
    __u32 uid;
    __u8 kind;
    __u8 denied;
    __u8 tainted;
    __u8 pad;
    struct dest dest;
    char comm[16];
};

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } MODE SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct dest); __type(value, __u8); } ALLOW SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, char[PATH_LEN]); __type(value, __u8); } WATCH_PATH SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, struct inode_key); __type(value, __u8); } WATCH_INODE SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536); __type(key, __u32); __type(value, __u64); } TAINTED SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 2); __type(key, __u32); __type(value, char[PATH_LEN]); } SCRATCH SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } DROPPED SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } EVENTS SEC(".maps");

static __always_inline void emit(__u8 kind, __u8 denied, __u8 tainted, const struct dest *d)
{
    struct event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
    if (!e) {
        __u32 zero = 0;
        __u64 *n = bpf_map_lookup_elem(&DROPPED, &zero);
        if (n)
            __sync_fetch_and_add(n, 1);
        return;
    }
    __builtin_memset(e, 0, sizeof(*e));
    e->ns = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->kind = kind;
    e->denied = denied;
    e->tainted = tainted;
    if (d)
        e->dest = *d;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline __u32 mode(void)
{
    __u32 zero = 0, *m = bpf_map_lookup_elem(&MODE, &zero);
    return m ? *m : LEARN;
}

static __always_inline int is_tainted(void)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    return bpf_map_lookup_elem(&TAINTED, &tgid) != 0;
}

// Returns 1 to allow, 0 to deny with EPERM.
static __always_inline int decide(const struct dest *d, __u8 kind)
{
    if (bpf_map_lookup_elem(&ALLOW, d))
        return 1;
    __u32 m = mode();
    int tainted = is_tainted();
    int deny = m == ENFORCE || (m == TAINT && tainted);
    emit(kind, deny, tainted, d);
    return !deny;
}

static __always_inline int v4(struct bpf_sock_addr *ctx, __u8 kind)
{
    struct dest d = {};
    __u32 ip = ctx->user_ip4;
    d.addr[10] = 0xff;
    d.addr[11] = 0xff;
    __builtin_memcpy(&d.addr[12], &ip, 4);
    d.port = bpf_ntohs((__u16)ctx->user_port);
    return decide(&d, kind);
}

static __always_inline int v6(struct bpf_sock_addr *ctx, __u8 kind)
{
    struct dest d = {};
    __u32 ip[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
    __builtin_memcpy(d.addr, ip, 16);
    d.port = bpf_ntohs((__u16)ctx->user_port);
    return decide(&d, kind);
}

SEC("cgroup/connect4") int on_connect4(struct bpf_sock_addr *ctx) { return v4(ctx, CONNECT); }
SEC("cgroup/connect6") int on_connect6(struct bpf_sock_addr *ctx) { return v6(ctx, CONNECT); }
SEC("cgroup/sendmsg4") int on_sendmsg4(struct bpf_sock_addr *ctx) { return v4(ctx, DATAGRAM); }
SEC("cgroup/sendmsg6") int on_sendmsg6(struct bpf_sock_addr *ctx) { return v6(ctx, DATAGRAM); }

// Raw IP sockets never call connect, so refuse to create them.
SEC("cgroup/sock_create") int on_sock_create(struct bpf_sock *sk)
{
    if (sk->type != SOCK_RAW)
        return 1;
    __u32 m = mode();
    int tainted = is_tainted();
    int deny = m == ENFORCE || (m == TAINT && tainted);
    emit(RAW_SOCKET, deny, tainted, 0);
    return !deny;
}

SEC("fentry/security_file_open") int BPF_PROG(on_file_open, struct file *file)
{
    __u32 zero = 0, one = 1;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct inode_key ik = {
        .ino = BPF_CORE_READ(file, f_inode, i_ino),
        .dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev),
    };
    int hit = bpf_map_lookup_elem(&WATCH_INODE, &ik) != 0;
    if (!hit) {
        char *buf = bpf_map_lookup_elem(&SCRATCH, &zero);
        char *key = bpf_map_lookup_elem(&SCRATCH, &one);
        if (!buf || !key || bpf_d_path(&file->f_path, buf, PATH_LEN) < 0)
            return 0;
        // bpf_d_path leaves junk after the terminator, which would break the
        // fixed-size key, so copy only the string into a zeroed buffer.
        __builtin_memset(key, 0, PATH_LEN);
        bpf_probe_read_kernel_str(key, PATH_LEN, buf);
        hit = bpf_map_lookup_elem(&WATCH_PATH, key) != 0;
    }
    if (hit) {
        __u64 now = bpf_ktime_get_ns();
        bpf_map_update_elem(&TAINTED, &tgid, &now, BPF_ANY);
        emit(SECRET_READ, 0, 1, 0);
    }
    return 0;
}

SEC("tp_btf/sched_process_fork") int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 from = BPF_CORE_READ(parent, tgid), to = BPF_CORE_READ(child, tgid);
    __u64 *t = bpf_map_lookup_elem(&TAINTED, &from);
    if (t && from != to) {
        __u64 when = *t;
        bpf_map_update_elem(&TAINTED, &to, &when, BPF_ANY);
    }
    return 0;
}

SEC("tp_btf/sched_process_exit") int BPF_PROG(on_exit, struct task_struct *task)
{
    __u32 pid = BPF_CORE_READ(task, pid), tgid = BPF_CORE_READ(task, tgid);
    if (pid == tgid)
        bpf_map_delete_elem(&TAINTED, &tgid);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
