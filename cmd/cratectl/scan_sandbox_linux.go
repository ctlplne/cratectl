// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock access rights for files and directories (Linux UAPI).
const (
	landlockReadRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	landlockFileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	landlockScopeAbstractUnixSocket = 0x1
	landlockScopeSignal             = 0x2
)

// landlockABI reports the kernel's Landlock ABI version, 0 without one.
func landlockABI() int {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// landlockUDP reports whether the kernel restricts UDP as well as TCP.
func landlockUDP() bool {
	if landlockABI() < 4 {
		return false
	}
	attr := unix.LandlockRulesetAttr{Handled_access_net: unix.LANDLOCK_ACCESS_NET_BIND_UDP | unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return false
	}
	unix.Close(int(fd))
	return true
}

// restrictSelf confines this process and what it executes: reads beneath
// spec.Read, reads and writes beneath spec.Write, every other filesystem
// access denied; from ABI 4 no TCP bind or connect, and from ABI 6 no
// signals or abstract Unix sockets outside the sandbox.
// currentThread identifies the OS thread the caller runs on.
func currentThread() int { return unix.Gettid() }

func restrictSelf(spec sandboxSpec) error {
	abi := landlockABI()
	if abi < 1 {
		return errors.New("Landlock is unavailable")
	}
	handled := uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SYM<<1 - 1) // the ABI 1 rights
	if abi >= 2 {
		handled |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handled |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		handled |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	if abi >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 6 {
		attr.Scoped = landlockScopeAbstractUnixSocket | landlockScopeSignal
	}
	// Older kernels accept the larger structure while the fields they do
	// not know are zero. UDP is restricted too where the kernel handles it;
	// a kernel that does not refuses the rights, and TCP alone is kept.
	create := func(attr unix.LandlockRulesetAttr) (uintptr, unix.Errno) {
		fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
		return fd, errno
	}
	withUDP := attr
	withUDP.Handled_access_net |= unix.LANDLOCK_ACCESS_NET_BIND_UDP | unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
	fd, errno := create(withUDP)
	if abi < 4 || errno == unix.EINVAL {
		fd, errno = create(attr)
	}
	if errno != 0 {
		return errno
	}
	ruleset := int(fd)
	defer unix.Close(ruleset)
	add := func(path string, access uint64) error {
		f, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return err
		}
		defer unix.Close(f)
		var st unix.Stat_t
		if err := unix.Fstat(f, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			access &= landlockFileRights
		}
		if access &= handled; access == 0 {
			return nil
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(f)}
		if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
			return errno
		}
		return nil
	}
	for _, p := range spec.List {
		if err := add(p, unix.LANDLOCK_ACCESS_FS_READ_DIR); err != nil {
			return err
		}
	}
	for _, p := range spec.Read {
		if err := add(p, landlockReadRights); err != nil {
			return err
		}
	}
	for _, p := range spec.Write {
		if err := add(p, handled); err != nil {
			return err
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); errno != 0 {
		return errno
	}
	return os.Setenv("CRATECTL_SCAN_SANDBOX", "landlock")
}
