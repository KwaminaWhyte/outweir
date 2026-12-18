// SPDX-License-Identifier: GPL-2.0
// Memory shared between processes. Nothing sees a write to it, so the mark goes to the memory when it is mapped or
// when its writer is marked, and reaches every process in the same session or service that has it mapped.
#define MAP_TYPE 0x0f
#define MAP_SHARED 1
#define MAP_SHARED_VALIDATE 3
#define CAN_WRITE 0xffff
// More mappings than there are slots. Such a process can't say which memory it shares, so it shares with its whole session.
#define OVER (1U << 16)
#define OVER_WRITER (1U << 17)
#define EVERYONE 2
// Kernels before 6.2 refuse a loop unless it ends in a jump back, which the compiler doesn't promise. Written out
// sixteen times there is no loop.
#define UNROLLED _Pragma("clang loop unroll(full)")

static __always_inline __u64 told(void)
{
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&TOLD, &zero);
    return n ? *n : 0;
}

// Names a whole session or service.
static __always_inline void wide(struct file_id *id, __u64 by_group)
{
    id->ino = by_group ? bpf_get_current_cgroup_id() : session();
    id->dev = by_group;
}

// A process with too many mappings hears every writer. The rest hear only `EVERYONE`: a writer with too many.
// It holds while the writer lives and for ten minutes after, as the memory outlives it.
static __always_inline __u64 hear_one(__u32 flags, __u64 by_group)
{
    struct file_id id;
    wide(&id, by_group);
    struct wide *w = bpf_map_lookup_elem(&WIDE, &id);
    if (!w || (w->reach != EVERYONE && !(flags & OVER)) || !near(w->cgroup, w->session))
        return 0;
    return bpf_map_lookup_elem(&TAINTED, &w->writer) || bpf_ktime_get_ns() - w->ns < COPY_WINDOW ? w->taint : 0;
}

static __always_inline __u64 heard_wide(__u32 flags)
{
    __u64 taint = hear_one(flags, 0);
    return taint ? taint : hear_one(flags, 1);
}

static __always_inline void tell_one(const struct wide *mine, __u64 by_group)
{
    struct file_id id;
    wide(&id, by_group);
    struct wide *w = bpf_map_lookup_elem(&WIDE, &id);
    // A lesser writer doesn't replace one that everyone must still hear.
    if (w && w->reach > mine->reach && w->writer != mine->writer && bpf_map_lookup_elem(&TAINTED, &w->writer))
        return;
    bpf_map_update_elem(&WIDE, &id, mine, BPF_ANY);
}

static __always_inline void tell_wide(__u32 pid, __u64 taint, __u32 reach)
{
    __u32 zero = 0;
    struct wide mine = { .taint = taint, .ns = bpf_ktime_get_ns(), .cgroup = bpf_get_current_cgroup_id(), .session = session(), .writer = pid, .reach = reach };
    tell_one(&mine, 0);
    tell_one(&mine, 1);
    __u64 *n = bpf_map_lookup_elem(&TOLD, &zero);
    if (n)
        __sync_fetch_and_add(n, 1);
}

// Also as a copied file, for a process that opens it later and reads it the usual way.
static __always_inline long tell_file(const struct file_id *id, __u64 taint)
{
    struct copy c = { .taint = taint, .ns = bpf_ktime_get_ns() };
    bpf_map_update_elem(&COPIES, id, &c, BPF_ANY);
    return tell_as(id, taint, 1);
}

// This process has just been marked: so is all the memory it can write.
__noinline int share(__u32 pid, __u64 taint)
{
    struct shared *s = bpf_map_lookup_elem(&SHARED, &pid);
    if (!s || !(s->flags & (CAN_WRITE | OVER_WRITER)))
        return 0;
    long failed = 0;
    UNROLLED
    for (__u32 i = 0; i < SLOTS; i++) {
        if (!(s->flags & (1U << i)))
            continue;
        struct file_id id = s->file[i];
        failed |= tell_file(&id, taint);
    }
    tell_wide(pid, taint, failed || s->flags & OVER_WRITER ? EVERYONE : 1);
    return 0;
}

// Marks this process if memory it has mapped holds a secret. Looks only when something was written since the last time.
__noinline __u64 mapped_taint(__u32 pid)
{
    struct shared *s = bpf_map_lookup_elem(&SHARED, &pid);
    __u64 now = told() + 1, taint = 0;
    if (!s || s->seen == now)
        return 0;
    s->seen = now;
    UNROLLED
    for (__u32 i = 0; i < SLOTS && !taint; i++) {
        if (i >= s->used)
            break;
        struct file_id id = s->file[i];
        struct channel *c = bpf_map_lookup_elem(&CHANNELS, &id);
        if (c && heeds(c))
            taint = c->taint;
    }
    if (!taint)
        taint = heard_wide(s->flags);
    return taint ? mark(pid, taint) : 0;
}

// Remembers that this process mapped a file, and judges it at once: the secret may already be there.
__noinline int note(__u64 ino, __u64 dev, __u32 writable)
{
    __u32 pid = tgid(), zero = 0, at = SLOTS;
    if (is_agent(pid))
        return 0;
    struct shared *s = bpf_map_lookup_elem(&SHARED, &pid);
    if (!s) {
        struct shared *blank = bpf_map_lookup_elem(&SHARED_SCRATCH, &zero);
        if (!blank)
            return 0;
        __builtin_memset(blank, 0, sizeof(*blank));
        bpf_map_update_elem(&SHARED, &pid, blank, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&SHARED, &pid);
        if (!s)
            return 0;
    }
    UNROLLED
    for (__u32 i = 0; i < SLOTS; i++) {
        if (i < s->used && s->file[i].ino == ino && s->file[i].dev == dev) {
            at = i;
            break;
        }
    }
    if (at == SLOTS && s->used < SLOTS) {
        at = s->used & (SLOTS - 1);
        s->file[at].ino = ino;
        s->file[at].dev = dev;
        s->used = at + 1;
    }
    if (at == SLOTS)
        s->flags |= writable ? OVER | OVER_WRITER : OVER;
    else if (writable)
        s->flags |= 1U << at;
    s->seen = 0;
    __u64 taint = taint_now(pid);
    if (taint && writable) {
        struct file_id id = { .ino = ino, .dev = dev };
        tell_file(&id, taint);
        tell_wide(pid, taint, at == SLOTS ? EVERYONE : 1);
    }
    return 0;
}

// A private mapping of a file still shows what others write to it, until this process changes that page itself.
static __always_inline int written(struct inode *inode)
{
    if (bpf_core_field_exists(inode->i_writecount) && BPF_CORE_READ(inode, i_writecount.counter) > 0)
        return 1;
    return BPF_CORE_READ(inode, i_mapping, i_mmap_writable.counter) > 0;
}

// Covers `mmap` of a file, POSIX shared memory, `memfd_create` and System V `shmat`.
SEC("fentry/security_mmap_file") int BPF_PROG(on_map, struct file *file, unsigned long prot, unsigned long flags)
{
    if (!file)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFREG)
        return 0;
    unsigned long type = flags & MAP_TYPE, fs = BPF_CORE_READ(inode, i_sb, s_magic);
    int open = type == MAP_SHARED || type == MAP_SHARED_VALIDATE;
    if (fs == PROC_MAGIC || fs == SYSFS_MAGIC || fs == CGROUP2_MAGIC || (!open && !written(inode)))
        return 0;
    struct file_id id = {};
    file_id(file, &id);
    return note(id.ino, id.dev, open && BPF_CORE_READ(file, f_mode) & FMODE_WRITE);
}

// Shared memory with no file, which a parent and its children use. The kernel gives it a file here.
SEC("fexit/shmem_zero_setup") int BPF_PROG(on_map_anonymous, struct vm_area_struct *vma, int ret)
{
    struct file *file = BPF_CORE_READ(vma, vm_file);
    struct file_id id = {};
    if (ret || !file)
        return 0;
    file_id(file, &id);
    return note(id.ino, id.dev, 1);
}
