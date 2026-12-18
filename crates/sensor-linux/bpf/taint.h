// SPDX-License-Identifier: GPL-2.0
// Which processes carry a secret, and how the mark moves between them.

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

// Not `static`, so the kernel checks each once and not again at every call. Kernels before 5.17 need them to return a number.
__noinline int share(__u32 pid, __u64 taint);
__noinline __u64 mapped_taint(__u32 pid);
__noinline int forget_mappings(__u32 pid);

static __always_inline int near(__u64 cgroup, __u32 sid)
{
    int same_group = bpf_get_current_ancestor_cgroup_id(1) && bpf_get_current_cgroup_id() == cgroup;
    return same_group || session() == sid;
}

// Readers elsewhere, such as log collectors, aren't marked: they read from everyone and would soon all be blocked.
static __always_inline int heeds(const struct channel *c)
{
    if (!c->lasting && bpf_ktime_get_ns() - c->ns > COPY_WINDOW)
        return 0;
    return near(c->cgroup, c->session);
}

// Marks this process as holding a copy, and with it the memory it shares.
static __always_inline __u64 mark(__u32 pid, __u64 taint)
{
    struct taint t = { .id = taint };
    bpf_map_update_elem(&TAINTED, &pid, &t, BPF_ANY);
    emit(COPY_READ, 0, 0, taint, 0, 0, 0);
    share(pid, taint);
    return taint;
}

// Marks this process if it may have received a secret through `id`.
static __always_inline __u64 check_channel(__u32 pid, const struct file_id *id)
{
    struct channel *c = bpf_map_lookup_elem(&CHANNELS, id);
    return c && heeds(c) ? mark(pid, c->taint) : 0;
}

// A read is seen before it waits for data, so what arrived is judged at the next step instead:
// another read, a connection, a send, a write or a new child.
static __always_inline __u64 taint_now(__u32 pid)
{
    __u64 taint = taint_of(pid);
    if (taint)
        return taint;
    struct file_id *id = bpf_map_lookup_elem(&HEARD, &pid);
    taint = id ? check_channel(pid, id) : 0;
    return taint ? taint : mapped_taint(pid);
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

static __always_inline long tell_as(const struct file_id *id, __u64 taint, __u32 lasting)
{
    struct channel c = { .taint = taint, .ns = bpf_ktime_get_ns(), .cgroup = bpf_get_current_cgroup_id(), .session = session(), .lasting = lasting };
    return bpf_map_update_elem(&CHANNELS, id, &c, BPF_ANY);
}

static __always_inline void tell(const struct file_id *id, __u64 taint) { tell_as(id, taint, 0); }

// A file that a marked process wrote. Whoever opens it in the next ten minutes is marked, and so is a process
// in the same session or service that already had it open and reads it.
static __always_inline long copied(const struct file_id *id, __u64 taint, __u32 lasting)
{
    __u32 zero = 0;
    struct copy c = { .taint = taint, .ns = bpf_ktime_get_ns() };
    bpf_map_update_elem(&COPIES, id, &c, BPF_ANY);
    bpf_map_update_elem(&WROTE, &zero, &c.ns, BPF_ANY);
    return tell_as(id, taint, lasting);
}

static __always_inline void file_id(struct file *file, struct file_id *id)
{
    id->ino = BPF_CORE_READ(file, f_inode, i_ino);
    id->dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
}
