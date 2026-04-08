#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define TASK_COMM_LEN 16
#define PATH_LEN 256
#define ARGV_LEN 256
#define ADDR_LEN 64
#define MODE_LEN 8

enum event_kind {
    EVENT_UNKNOWN = 0,
    EVENT_FILE_READ = 1,
    EVENT_FILE_WRITE = 2,
    EVENT_PROCESS_EXEC = 3,
    EVENT_NETWORK_CONNECT = 4,
    EVENT_PERMISSION_CHANGE = 5,
};

struct event_t {
    __u8 kind;
    __u8 _pad1[3];
    __s32 pid;
    __s32 ppid;
    __u32 uid;
    __u64 ts_ns;
    __u16 port;
    __u8 _pad2[6];
    char comm[TASK_COMM_LEN];
    char path[PATH_LEN];
    char argv[ARGV_LEN];
    char address[ADDR_LEN];
    char mode[MODE_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} EVENTS SEC(".maps");

static __always_inline int submit_event(struct event_t *e) {
    long ret;
    ret = bpf_ringbuf_output(&EVENTS, e, sizeof(*e), 0);
    return ret;
}

static __always_inline void fill_common(struct event_t *e) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    e->pid = pid_tgid >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = uid_gid & 0xffffffff;
    e->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline void write_mode(char *dst, __u32 mode) {
    dst[0] = ((mode >> 6) & 7) + '0';
    dst[1] = ((mode >> 3) & 7) + '0';
    dst[2] = (mode & 7) + '0';
    dst[3] = '\0';
}

SEC("tracepoint/syscalls/sys_enter_execve")
int sys_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_PROCESS_EXEC;

    const char *filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), filename);
    bpf_probe_read_user_str(&e.argv, sizeof(e.argv), filename);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int sys_enter_execveat(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_PROCESS_EXEC;

    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), filename);
    bpf_probe_read_user_str(&e.argv, sizeof(e.argv), filename);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_open")
int sys_enter_open(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    __s32 flags;
    fill_common(&e);

    const char *path = (const char *)ctx->args[0];
    flags = (__s32)ctx->args[1];
    e.kind = (flags & 0x3) ? EVENT_FILE_WRITE : EVENT_FILE_READ;
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    __s32 flags;
    fill_common(&e);

    const char *path = (const char *)ctx->args[1];
    flags = (__s32)ctx->args[2];
    e.kind = (flags & 0x3) ? EVENT_FILE_WRITE : EVENT_FILE_READ;
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int sys_enter_openat2(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_FILE_READ;
    const char *path = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    struct sockaddr_in sa4 = {};
    fill_common(&e);
    e.kind = EVENT_NETWORK_CONNECT;

    struct sockaddr *user_sa = (struct sockaddr *)ctx->args[1];
    bpf_probe_read_user(&sa4, sizeof(sa4), user_sa);
    if (sa4.sin_family == AF_INET) {
        __u32 ip = (__u32)sa4.sin_addr.s_addr;
        __u16 p = (__u16)sa4.sin_port;
        e.port = __builtin_bswap16(p);
        __u8 a = ip & 0xff;
        __u8 b = (ip >> 8) & 0xff;
        __u8 c = (ip >> 16) & 0xff;
        __u8 d = (ip >> 24) & 0xff;
        bpf_snprintf(e.address, sizeof(e.address), "%d.%d.%d.%d", a, b, c, d);
    }
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int sys_enter_sendto(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_NETWORK_CONNECT;
    bpf_snprintf(e.address, sizeof(e.address), "sendto");
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_chmod")
int sys_enter_chmod(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_PERMISSION_CHANGE;
    const char *path = (const char *)ctx->args[0];
    __u32 mode = (__u32)ctx->args[1];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    write_mode(e.mode, mode);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_rename")
int sys_enter_rename(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_FILE_WRITE;
    const char *oldpath = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), oldpath);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int sys_enter_unlink(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_FILE_WRITE;
    const char *path = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    return submit_event(&e);
}

SEC("tracepoint/syscalls/sys_enter_mkdir")
int sys_enter_mkdir(struct trace_event_raw_sys_enter *ctx) {
    struct event_t e = {};
    fill_common(&e);
    e.kind = EVENT_FILE_WRITE;
    const char *path = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e.path, sizeof(e.path), path);
    return submit_event(&e);
}
