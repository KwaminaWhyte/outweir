// SPDX-License-Identifier: GPL-2.0
// Marks processes that read watched files and decides on outbound traffic.
// All decisions happen here, so they hold even if the agent is slow or dead.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "defs.h"
#include "taint.h"
#include "memory.h"
#include "autorun.h"
#include "dns.h"
#include "net.h"

// Reading another process's /proc/<pid>/environ takes the secrets in its environment. The file is named
// "environ" under a numeric directory on a proc filesystem.
static __always_inline int is_environ(const char *n)
{
    return n[0] == 'e' && n[1] == 'n' && n[2] == 'v' && n[3] == 'i' && n[4] == 'r' && n[5] == 'o' && n[6] == 'n' && n[7] == 0;
}

// The owning PID from the "/proc/<pid>/" directory this file sits in. Zero for "self", "task" and the like.
static __always_inline __u32 dir_pid(struct dentry *parent)
{
    char d[11] = {};
    bpf_probe_read_kernel_str(d, sizeof(d), BPF_CORE_READ(parent, d_name.name));
    __u32 v = 0;
    UNROLLED
    for (int i = 0; i < 10; i++) {
        if (d[i] < '0' || d[i] > '9')
            break;
        v = v * 10 + (__u32)(d[i] - '0');
    }
    return v;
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
    // Taking another process's environment counts as reading its secret, but only when it holds a watched one,
    // so the many ordinary readers of /proc/<pid>/environ are left alone.
    struct settings *es = settings();
    if (es && es->watch_env && (file->f_mode & FMODE_READ)
        && BPF_CORE_READ(file, f_inode, i_sb, s_magic) == PROC_SUPER_MAGIC) {
        char nm[9] = {};
        bpf_probe_read_kernel_str(nm, sizeof(nm), BPF_CORE_READ(file, f_path.dentry, d_name.name));
        __u32 target = is_environ(nm) ? dir_pid(BPF_CORE_READ(file, f_path.dentry, d_parent)) : 0;
        if (target && target != pid) {
            struct taint *tt = bpf_map_lookup_elem(&TAINTED, &target);
            if (tt)
                mark(pid, tt->id);
        }
    }
    if (file->f_mode & FMODE_WRITE)
        changed((__u64)BPF_CORE_READ(file, f_path.dentry), id.ino, OPENED, bpf_map_lookup_elem(&AUTORUN_FILE, &id) != 0);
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
        struct settings *s = settings();
        // Opening only to write shows nothing, so the tool that renews a login still can.
        int refuse = w->refuse && s && s->mode != LEARN && file->f_mode & FMODE_READ;
        if (refuse && has_lsm) {
            // Refused before it has the file, so it holds no secret and isn't marked.
            __u32 tid = (__u32)bpf_get_current_pid_tgid();
            bpf_map_update_elem(&REFUSED, &tid, &id, BPF_ANY);
            emit(SECRET_READ, 1, 0, taint, w->file, 0, 0);
            return 0;
        }
        struct taint t = { .id = taint ? taint : now };
        bpf_map_update_elem(&TAINTED, &pid, &t, BPF_ANY);
        emit(SECRET_READ, refuse, 0, t.id, w->file, 0, 0);
        if (!taint)
            share(pid, t.id);
        // Without BPF LSM the open can't be refused, so end the process before it returns from the call.
        // It stays marked, in case a read and a send were queued along with the open.
        if (refuse)
            bpf_send_signal(SIGKILL);
        return 0;
    }
    struct copy *c = taint ? 0 : bpf_map_lookup_elem(&COPIES, &id);
    if (c && now - c->ns < COPY_WINDOW)
        mark(pid, c->taint);
    return 0;
}

// Runs after `on_file_open`, which chose. Another security module may have refused in between, so the
// note can be about an earlier file: it counts only for the file it names.
SEC("lsm/file_open") int BPF_PROG(on_open_lsm, struct file *file, int ret)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct file_id *noted = bpf_map_lookup_elem(&REFUSED, &tid);
    if (!noted)
        return ret;
    struct file_id id = {};
    file_id(file, &id);
    int same = noted->ino == id.ino && noted->dev == id.dev;
    bpf_map_delete_elem(&REFUSED, &tid);
    return same ? -EPERM : ret;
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
    if (type == S_IFREG && mask & MAY_READ && !(mask & MAY_WRITE)) {
        // The file may have been opened before a marked process wrote to it, so `on_file_open` saw nothing.
        __u32 zero = 0, pid = tgid();
        __u64 *wrote = bpf_map_lookup_elem(&WROTE, &zero);
        if (!wrote || !*wrote || bpf_ktime_get_ns() - *wrote > COPY_WINDOW || taint_of(pid) || is_agent(pid))
            return 0;
        file_id(file, &id);
        check_channel(pid, &id);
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
    copied(&id, taint, 0);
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
    // A child keeps every mapping its parent had.
    struct shared *s = bpf_map_lookup_elem(&SHARED, &from);
    if (s)
        bpf_map_update_elem(&SHARED, &to, s, BPF_ANY);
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
    forget_mappings(pid);
    // The agent matches the secret names, so the whole environment goes to it, capped and only when it is watching.
    struct settings *st = settings();
    if (st && st->watch_env) {
        unsigned long es = BPF_CORE_READ(task, mm, env_start), ee = BPF_CORE_READ(task, mm, env_end);
        __u64 elen = ee > es ? ee - es : 0;
        if (elen > ENV_LEN)
            elen = ENV_LEN;
        if (elen) {
            // Same trick as the DNS copy: older verifiers follow a range but not `elen != 0`.
            __u64 last = elen - 1;
            asm volatile("" : "+r"(last));
            if (last < ENV_LEN) {
                struct held_event *h = bpf_ringbuf_reserve(&HELD, sizeof(*h), 0);
                if (h) {
                    __builtin_memset(h, 0, sizeof(*h) - ENV_LEN - sizeof(h->tail));
                    h->tail = 0;
                    h->pid = pid;
                    h->len = last + 1;
                    h->proc = *p;
                    if (bpf_probe_read_user(h->env, last + 1, (void *)es))
                        bpf_ringbuf_discard(h, 0);
                    else
                        bpf_ringbuf_submit(h, 0);
                }
            }
        }
    }
    return 0;
}

SEC("tp_btf/sched_process_exit") int BPF_PROG(on_exit, struct task_struct *task)
{
    __u32 pid = BPF_CORE_READ(task, pid), group = BPF_CORE_READ(task, tgid);
    if (pid == group) {
        bpf_map_delete_elem(&TAINTED, &group);
        bpf_map_delete_elem(&PROCS, &group);
        bpf_map_delete_elem(&HEARD, &group);
        bpf_map_delete_elem(&SHARED, &group);
        bpf_map_delete_elem(&AGENTS, &group);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
