# bpftoken

A tool to create a bpf token using delegation with a single binary. This requires kernel 6.9+.

`sudo go run main.go`

```go
➜ main ✗ % sudo go run main.go
[sudo] password for naveen: 
[parent] running as host root (uid 0 )
[child]  running as uid 0 inside a new user namespace
[child] gets the socket from parent which is fd 3 and opens an empty bpffs (fd 6 ), sends it to parent for delegation and waits for ack
[parent] gets child's bpffs over socket (fd 5 ), sets delegation (cmds/maps/progs/attachs = any), creates superblock and sends ack
[child] mounts delegated bpffs at /tmp/bpffs-ok (mntfd 7 ) and creates a BPF token (fd 9 )
[child] gets the token fdinfo and the delegated powers are:
pos:    0
flags:  02000002
mnt_id: 2292
ino:    90635122
allowed_cmds:   any
allowed_maps:   any
allowed_progs:  any
allowed_attachs:        any
```