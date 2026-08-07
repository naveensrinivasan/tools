#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

extern __u64 *bpf_session_cookie(void *ctx) __weak __ksym;
extern bool bpf_session_is_return(void *ctx) __weak __ksym;

const volatile __u32 self_tgid;
const volatile __u32 target_tgid;

struct openat_event {
	__u32 pid;
	__u32 tgid;
	__s32 fd;
	__s32 err;
	char comm[16];
	char path[256];
};

struct openat_event *unused_openat_event_type;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("fsession/__x64_sys_openat")
int BPF_PROG(opensnoop, struct pt_regs *regs, long ret)
{
	__u64 *cookie = bpf_session_cookie(ctx);
	struct openat_event *e;
	__u64 path_ptr;
	__u64 pid_tgid;

	if (!cookie)
		return 0;

	if (!bpf_session_is_return(ctx)) {
		__u32 tgid = bpf_get_current_pid_tgid() >> 32;

		if (tgid == self_tgid)
			return 0;
		if (target_tgid && tgid != target_tgid)
			return 0;
		// TOCTOU race condition
		*cookie = (__u64)PT_REGS_PARM2_CORE_SYSCALL(regs); 
		return 0;
	}

	path_ptr = *cookie;
	*cookie = 0;
	if (!path_ptr)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	if (bpf_probe_read_user_str(e->path, sizeof(e->path),
				    (void *)path_ptr) <= 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	pid_tgid = bpf_get_current_pid_tgid();
	e->pid = (__u32)pid_tgid;
	e->tgid = (__u32)(pid_tgid >> 32);
	if (ret >= 0) {
		e->fd = (__s32)ret;
		e->err = 0;
	} else {
		e->fd = -1;
		e->err = (__s32)(-ret);
	}
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
