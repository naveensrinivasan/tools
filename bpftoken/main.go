package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const bpfTokenCreate = 36

type tokenCreateAttr struct {
	Flags   uint32
	BpffsFd uint32
	_       [112]byte
}

func main() {
	if len(os.Args) < 2 || os.Args[1] != "-child" {
		fmt.Println("[parent] running as host root (uid", os.Getuid(), ")")
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "socketpair: %v\n", err)
			os.Exit(1)
		}

		buf := make([]byte, 1)
		oob := make([]byte, unix.CmsgSpace(4))

		cmd := exec.Command(os.Args[0], "-child")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getuid(), Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getgid(), Size: 1},
			},
		}
		cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(fds[1]), "child-sock")}
		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "exec: %v\n", err)
			os.Exit(1)
		}
		unix.Close(fds[1])
		_, oobn, _, _, err := unix.Recvmsg(fds[0], buf, oob, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "recvmsg: %v\n", err)
			os.Exit(1)
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse socket control message: %v\n", err)
			os.Exit(1)
		}

		recvFds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse unix rights: %v\n", err)
			os.Exit(1)
		}

		parentFsFd := recvFds[0]
		err = unix.FsconfigSetString(parentFsFd, "delegate_cmds", "any")
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsconfig set string: %v\n", err)
			os.Exit(1)
		}
		err = unix.FsconfigSetString(parentFsFd, "delegate_maps", "any")
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsconfig set string: %v\n", err)
			os.Exit(1)
		}
		err = unix.FsconfigSetString(parentFsFd, "delegate_progs", "any")
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsconfig set string: %v\n", err)
			os.Exit(1)
		}
		err = unix.FsconfigSetString(parentFsFd, "delegate_attachs", "any")
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsconfig set string: %v\n", err)
			os.Exit(1)
		}
		err = unix.FsconfigCreate(parentFsFd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsconfig create: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("[parent] gets child's bpffs over socket (fd", parentFsFd, "), sets delegation (cmds/maps/progs/attachs = any), creates superblock and sends ack")
		unix.Write(fds[0], []byte{1})
		err = cmd.Wait()
		if err != nil {
			fmt.Fprintf(os.Stderr, "wait: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if os.Args[1] == "-child" {
		fmt.Println("[child]  running as uid", os.Getuid(), "inside a new user namespace")
		fsfd, err := unix.Fsopen("bpf", 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsopen bpf: %v\n", err)
			os.Exit(1)
		}
		defer unix.Close(fsfd)
		sock := os.NewFile(3, "parent-sock")
		if sock == nil {
			fmt.Fprintf(os.Stderr, "new file: %v\n", errors.New("socket is nil"))
			os.Exit(1)
		}
		rights := unix.UnixRights(fsfd) // returns []byte
		err = unix.Sendmsg(3, []byte{1}, rights, nil, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sendmsg: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[child] gets the socket from parent which is fd 3 and opens an empty bpffs (fd", fsfd, "), sends it to parent for delegation and waits for ack")
		ack := make([]byte, 1)
		_, err = unix.Read(3, ack)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read: %v\n", err)
			os.Exit(1)
		}
		if ack[0] != 1 {
			fmt.Fprintf(os.Stderr, "ack: %v\n", ack)
			os.Exit(1)
		}
		mntfd, err := unix.Fsmount(fsfd, 0, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fsmount: %v\n", err)
			os.Exit(1)
		}
		defer unix.Close(mntfd)
		err = unix.Mkdir("/tmp/bpffs-ok", 0700)
		if err != nil {
			if !errors.Is(err, syscall.EEXIST) {
				fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
				os.Exit(1)
			}
		}

		err = unix.MoveMount(mntfd, "", unix.AT_FDCWD, "/tmp/bpffs-ok", unix.MOVE_MOUNT_F_EMPTY_PATH)
		if err != nil {
			fmt.Fprintf(os.Stderr, "movemount: %v\n", err)
			os.Exit(1)
		}
		bpffsFd, err := unix.Open("/tmp/bpffs-ok", unix.O_DIRECTORY, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open: %v\n", err)
			os.Exit(1)
		}
		defer unix.Close(bpffsFd)
		attr := tokenCreateAttr{BpffsFd: uint32(bpffsFd)}
		tokenFd, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(bpfTokenCreate),
			uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
		if errno != 0 {
			fmt.Fprintf(os.Stderr, "token create: %v\n", errno)
			os.Exit(1)
		}
		fmt.Println("[child] mounts delegated bpffs at /tmp/bpffs-ok (mntfd", mntfd, ") and creates a BPF token (fd", tokenFd, ")")
		fdinfoPath := fmt.Sprintf("/proc/self/fdinfo/%d", tokenFd)
		fdinfo, err := os.ReadFile(fdinfoPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read fdinfo: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[child] gets the token fdinfo and the delegated powers are:\n%s", fdinfo)
	}
}
