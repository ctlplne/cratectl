//go:build darwin || linux

// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func regularReadFlags() int { return syscall.O_NONBLOCK | syscall.O_NOFOLLOW }
func platformRootIdentity(root *os.Root, info os.FileInfo) (string, error) {
	return platformFileIdentity(info), nil
}
func platformFileIdentity(info os.FileInfo) string {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d:%d", stat.Dev, stat.Ino, stat.Mode)
	}
	return info.Name() + ":" + info.Mode().String()
}

// verifiedIdentity is an open file's identity for verified reads (ADR
// 0154): device, inode, size, and modification and change times, with the
// change time.
func verifiedIdentity(f *os.File) (string, time.Time, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", time.Time{}, false
	}
	changed := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	return fmt.Sprintf("%d:%d:%d:%d.%d:%d.%d", st.Dev, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec), changed, true
}
