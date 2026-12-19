// SPDX-License-Identifier: GPL-2.0
// Observe-only tracing of execve, setuid and ptrace entry. Events go to a ring buffer.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define COMM_LEN 16
#define PATH_LEN 256

/* Minimal CO-RE view of task_struct; offsets are relocated at load time. */
struct task_struct {
    int tgid;
    struct task_struct *real_parent;
    char comm[COMM_LEN];
} __attribute__((preserve_access_index));

/* Layout of the syscalls:sys_enter_* tracepoint record. */
struct sys_enter_ctx {
    __u64 common;
    long id;
    unsigned long args[6];
};

enum syscall_type { SYS_EXECVE = 1, SYS_SETUID = 2, SYS_PTRACE = 3 };

struct event {
    __u64 timestamp;          /* ns since boot */
    __u32 pid, ppid, uid, syscall;
    __u64 arg0, arg1;         /* setuid: uid; ptrace: request, target pid */
    char comm[COMM_LEN];      /* caller, BEFORE any exec takes effect */
    char parent_comm[COMM_LEN];
    char filename[PATH_LEN];  /* execve target only */
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline struct event *reserve(__u32 type)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0; /* buffer full: event is dropped */

    struct task_struct *task = (void *)bpf_get_current_task();

    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->syscall = type;
    e->arg0 = 0;
    e->arg1 = 0;
    e->filename[0] = '\0';
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);
    return e;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct sys_enter_ctx *ctx)
{
    struct event *e = reserve(SYS_EXECVE);
    if (!e)
        return 0;
    bpf_probe_read_user_str(e->filename, sizeof(e->filename), (const void *)ctx->args[0]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int trace_setuid(struct sys_enter_ctx *ctx)
{
    struct event *e = reserve(SYS_SETUID);
    if (!e)
        return 0;
    e->arg0 = (__u32)ctx->args[0];
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int trace_ptrace(struct sys_enter_ctx *ctx)
{
    struct event *e = reserve(SYS_PTRACE);
    if (!e)
        return 0;
    e->arg0 = ctx->args[0];
    e->arg1 = ctx->args[1];
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
