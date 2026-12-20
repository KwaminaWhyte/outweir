// SPDX-License-Identifier: GPL-2.0
// Tells the agent when a file that runs code later may have changed: a shell profile, a git hook, an editor's settings.
// The kernel only compares names. The agent works out the full path and decides.

static __always_inline int named(void *map, struct dentry *d)
{
    char key[NAME_LEN] = {};
    bpf_probe_read_kernel_str(key, sizeof(key), BPF_CORE_READ(d, d_name.name));
    return bpf_map_lookup_elem(map, key) != 0;
}

// Not `static`, and takes numbers, so kernels before 5.17 check it once.
__noinline int changed(__u64 dentry, __u64 ino, __u32 how, __u32 known)
{
    struct dentry *d = (void *)dentry;
    if (!d)
        return 0;
    if (!known && !named(&AUTORUN_NAME, d) && !named(&AUTORUN_DIR, BPF_CORE_READ(d, d_parent)))
        return 0;
    __u32 pid = tgid();
    if (over_budget(pid, FILE_CHANGE, bpf_ktime_get_ns())) {
        count_lost(2);
        return 0;
    }
    struct change *e = bpf_ringbuf_reserve(&CHANGED, sizeof(*e), 0);
    if (!e) {
        count_lost(0);
        return 0;
    }
    // Too large to clear at once. Every field is set here, and the agent reads only `steps` names, each up to its end.
    e->whole = 0;
    e->steps = 0;
    e->ino = ino;
    e->dev = BPF_CORE_READ(d, d_parent, d_inode, i_sb, s_dev);
    e->cgroup = bpf_get_current_cgroup_id();
    e->pid = pid;
    e->how = how;
    exe_id(&e->exe);
    struct proc_info *p = bpf_map_lookup_elem(&PROCS, &pid);
    if (p)
        e->proc = *p;
    else
        __builtin_memset(&e->proc, 0, sizeof(e->proc));
    // From the file up to the top of its filesystem. Deeper than STEPS folders, the agent is told it isn't whole.
    UNROLLED
    for (__u32 i = 0; i < STEPS; i++) {
        e->name[i][0] = 0;
        bpf_probe_read_kernel_str(e->name[i], STEP_LEN, BPF_CORE_READ(d, d_name.name));
        e->steps = i + 1;
        struct dentry *up = BPF_CORE_READ(d, d_parent);
        if (!up || up == d) {
            e->whole = 1;
            break;
        }
        d = up;
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// `changed` takes addresses as plain numbers, and the kernel doesn't accept a typed argument as one. Read through
// the list of arguments, it is a number.
static __always_inline __u64 plain(unsigned long long *ctx, int n)
{
    __u64 address = 0;
    bpf_probe_read_kernel(&address, sizeof(address), &ctx[n]);
    return address;
}

// Most programs save a file by writing a new one and moving it into place.
SEC("fentry/security_inode_rename") int BPF_PROG(on_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    changed(plain(ctx, 3), BPF_CORE_READ(old_dentry, d_inode, i_ino), MOVED, 0);
    // An exchange puts the other file under the old name too.
    if (flags & RENAME_EXCHANGE)
        changed(plain(ctx, 1), BPF_CORE_READ(new_dentry, d_inode, i_ino), MOVED, 0);
    return 0;
}

SEC("fentry/security_inode_link") int BPF_PROG(on_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    return changed(plain(ctx, 2), BPF_CORE_READ(old_dentry, d_inode, i_ino), LINKED, 0);
}

SEC("fentry/security_inode_symlink") int BPF_PROG(on_symlink, struct inode *dir, struct dentry *dentry)
{
    return changed(plain(ctx, 1), 0, LINKED, 0);
}
