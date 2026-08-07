#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>

struct openat_event {
	__u32 pid;
	__u32 tgid;
	__s32 fd;
	__s32 err;
	char  comm[16];
	char  path[256];
};

#ifndef BPF_TRACE_FSESSION
#define BPF_TRACE_FSESSION 58
#endif

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static int on_event(void *ctx, void *data, size_t len)
{
	const struct openat_event *e = data;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;

	if (e->err)
		printf("%-16s %7u  %s  err=%d\n",
		       e->comm, e->tgid, e->path, e->err);
	else
		printf("%-16s %7u  %s  fd=%d\n",
		       e->comm, e->tgid, e->path, e->fd);
	fflush(stdout);
	return 0;
}

static int prepare_fsession(struct bpf_program *prog)
{
	int err;

	err = bpf_program__set_type(prog, BPF_PROG_TYPE_TRACING);
	if (err)
		return err;
	err = bpf_program__set_expected_attach_type(prog, BPF_TRACE_FSESSION);
	if (err)
		return err;
	return bpf_program__set_attach_target(prog, 0, "__x64_sys_openat");
}

static int set_self_tgid(struct bpf_object *obj, __u32 self)
{
	struct bpf_map *map;
	size_t sz = 0;
	void *p;

	bpf_object__for_each_map(map, obj) {
		const char *name = bpf_map__name(map);

		if (!name || !strstr(name, "rodata"))
			continue;
		p = bpf_map__initial_value(map, &sz);
		if (!p || sz < sizeof(__u32))
			return -EINVAL;
		memcpy(p, &self, sizeof(self));
		return 0;
	}
	return -ENOENT;
}

int main(int argc, char **argv)
{
	const char *obj_path = "bpf/output/opensnoop.bpf.o";
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_map *events;
	struct ring_buffer *rb = NULL;
	int err = 0, link_fd = -1;

	if (argc > 1)
		obj_path = argv[1];

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "open %s: %s\n", obj_path, strerror(errno));
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "opensnoop");
	if (!prog) {
		fprintf(stderr, "program opensnoop not found in object\n");
		err = 1;
		goto out;
	}

	err = prepare_fsession(prog);
	if (err) {
		fprintf(stderr, "prepare fsession: %s\n", strerror(-err));
		goto out;
	}

	err = set_self_tgid(obj, (__u32)getpid());
	if (err)
		fprintf(stderr, "warning: could not set self_tgid (%s)\n",
			strerror(-err));

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "load: %s\n", strerror(-err));
		goto out;
	}

	link_fd = bpf_link_create(bpf_program__fd(prog), 0,
				  BPF_TRACE_FSESSION, NULL);
	if (link_fd < 0) {
		err = -errno;
		fprintf(stderr, "attach fsession: %s\n", strerror(errno));
		goto out;
	}

	events = bpf_object__find_map_by_name(obj, "events");
	if (!events) {
		fprintf(stderr, "map events not found\n");
		err = 1;
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(events), on_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new: %s\n", strerror(errno));
		err = 1;
		goto out;
	}

	fprintf(stderr, "opensnoop attached to __x64_sys_openat (fsession)\n");
	fprintf(stderr, "Ctrl-C to stop.\n");

	while (!stop) {
		err = ring_buffer__poll(rb, 100);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "poll: %s\n", strerror(-err));
			break;
		}
		err = 0;
	}

out:
	ring_buffer__free(rb);
	if (link_fd >= 0)
		close(link_fd);
	bpf_object__close(obj);
	return err ? 1 : 0;
}
