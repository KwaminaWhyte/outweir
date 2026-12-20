// SPDX-License-Identifier: GPL-2.0
// Kernel types, shared layouts and maps.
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
#define SLOTS 16
// How far below the top a service, container or pod may be. A pod on a cluster that itself runs in a container is at 6.
#define UNIT_DEPTH 8
#define PATH_LEN 256
#define TEXT_LEN 128
// A name the kernel compares, one folder's name in a reported path, and how many folders up a path is followed.
#define NAME_LEN 32
#define STEP_LEN 48
#define STEPS 16
#define RENAME_EXCHANGE 2
#define DNS_PORT 53
#define DNS_LEN 1024
// The most environment bytes copied to the agent at exec, when any secret env name is watched.
#define ENV_LEN 4096
#define PROC_SUPER_MAGIC 0x9fa0
#define DNS_BURST 2000
#define DNS_WINDOW (SECOND / 10)
// A program may connect within microseconds of a name's answer, before the agent has added the address to the rules
// by name. A refusal that soon after an answer waits this long for the agent first.
#define ANSWER_FRESH (SECOND / 50)
#define ANSWER_WAIT (SECOND / 50)
#define ANSWER_TRIES 400000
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
enum kind { SECRET_READ = 1, COPY_READ, CONNECT, DATAGRAM, RAW_SOCKET, PACKET_SOCKET, SEND, SEND_BLOCKED, DNS_QUERY, DNS_ANSWER, FILE_CHANGE };
enum how { OPENED = 0, MOVED, LINKED };

// Only the kernel fields used here. CO-RE fixes the offsets at load time.
#define CORE __attribute__((preserve_access_index))
struct qstr { const unsigned char *name; } CORE;
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; } CORE;
struct path { struct dentry *dentry; } CORE;
struct super_block { __u32 s_dev; unsigned long s_magic; } CORE;
typedef struct { int counter; } CORE atomic_t;
struct address_space { atomic_t i_mmap_writable; } CORE;
struct inode { __u16 i_mode; unsigned long i_ino; struct super_block *i_sb; atomic_t i_writecount; struct address_space *i_mapping; } CORE;
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; void *private_data; } CORE;
struct mm_struct { struct file *exe_file; unsigned long arg_start; unsigned long arg_end; unsigned long env_start; unsigned long env_end; } CORE;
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
struct vm_area_struct { struct file *vm_file; } CORE;

struct file_id { __u64 ino; __u64 dev; };
struct taint { __u64 id; };
struct copy { __u64 taint; __u64 ns; };
// `lasting` is 0 for a pipe or socket, which forgets after ten minutes. Shared memory keeps what was written.
struct channel { __u64 taint, ns, cgroup; __u32 session, lasting; };
// The files a process shares memory through. Bits 0 to 15 of `flags` say which it can write.
// What a process with too many mappings to list may have written, for its whole session or service.
struct wide { __u64 taint, ns, cgroup; __u32 session, writer, reach, pad; };
struct shared { __u64 seen; __u32 used; __u32 flags; struct file_id file[SLOTS]; };
// `refuse` is 1 when only the watch's readers may open the file for reading.
struct watch { __u32 file; __u32 group; __u32 refuse; };
struct reader { struct file_id exe; __u64 group; };
struct outbound { __u64 bytes; __u64 reported; __u32 approved; __u32 told; };
struct proc_info { char exe[TEXT_LEN]; char args[TEXT_LEN]; };
// `watch_env` is 1 when at least one secret environment-variable name is watched, so exec ships the environment.
struct settings { __u32 mode; __u32 shapes; __u32 watch_env; };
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

// `name` runs from the file up to the top of its filesystem. `whole` is 0 when the path was deeper than STEPS.
struct change {
    __u64 ino, dev, cgroup;
    __u32 pid, steps, how, whole;
    struct file_id exe;
    struct proc_info proc;
    char name[STEPS][STEP_LEN];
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

// A process's environment at exec, copied to the agent, which matches the watched names itself.
struct held_event {
    __u32 pid, len;
    struct proc_info proc;
    char env[ENV_LEN];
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
MAP(AUTORUN_NAME, BPF_MAP_TYPE_HASH, 1024, char[NAME_LEN], __u8);
MAP(AUTORUN_DIR, BPF_MAP_TYPE_HASH, 1024, char[NAME_LEN], __u8);
MAP(AUTORUN_FILE, BPF_MAP_TYPE_HASH, 4096, struct file_id, __u8);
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
// When each process last got an answer to a name lookup.
MAP(ANSWERED, BPF_MAP_TYPE_LRU_HASH, 8192, __u32, __u64);
// Set when the program is loaded: kernels before 5.17 have no `bpf_loop`, so there a refusal can't wait.
const volatile __u32 can_wait = 0;
// The file each thread is about to be refused, told by the hook that sees an open to the one that can refuse it.
MAP(REFUSED, BPF_MAP_TYPE_LRU_HASH, 1024, __u32, struct file_id);
// Set when the program is loaded: with BPF LSM an open can be refused, without it the program is ended.
const volatile __u32 has_lsm = 0;
MAP(LOST, BPF_MAP_TYPE_ARRAY, 3, __u32, __u64);
MAP(BUDGET, BPF_MAP_TYPE_LRU_HASH, 8192, struct budget_key, struct budget);
MAP(SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 2, __u32, char[PATH_LEN]);
MAP(PROC_SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct proc_info);
MAP(UPLOAD_SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct upload);
MAP(SHARED_SCRATCH, BPF_MAP_TYPE_PERCPU_ARRAY, 1, __u32, struct shared);
// Kept so that hooks left by an old agent recognise the new one during a restart.
KEPT(AGENTS, BPF_MAP_TYPE_HASH, 16, __u32, __u8);
KEPT(TAINTED, BPF_MAP_TYPE_LRU_HASH, 65536, __u32, struct taint);
KEPT(COPIES, BPF_MAP_TYPE_LRU_HASH, 16384, struct file_id, struct copy);
KEPT(CHANNELS, BPF_MAP_TYPE_LRU_HASH, 16384, struct file_id, struct channel);
KEPT(SHARED, BPF_MAP_TYPE_LRU_HASH, 16384, __u32, struct shared);
KEPT(WIDE, BPF_MAP_TYPE_LRU_HASH, 4096, struct file_id, struct wide);
// When a marked process last wrote a file. Until one has, a read of a file costs one cheap lookup.
KEPT(WROTE, BPF_MAP_TYPE_ARRAY, 1, __u32, __u64);
// Counts secrets written to shared memory, so readers look again only when something changed.
KEPT(TOLD, BPF_MAP_TYPE_ARRAY, 1, __u32, __u64);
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
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 19); } CHANGED SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } HELD SEC(".maps");
