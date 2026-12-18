package main

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"runtime"
	"strings"
)

// Copy the access ACL before chmod: its mask is represented by the group bits.
// A directory default ACL must not silently grant new readers to a replacement.
// Never copy execution capabilities or content signatures to new bytes.
func copyReplacementMetadata(source, dest *os.File) error {
	defer runtime.KeepAlive(source)
	defer runtime.KeepAlive(dest)
	src, dst := int(source.Fd()), int(dest.Fd())
	const acl = "system.posix_acl_access"
	names := make([]byte, 64<<10)
	n, err := unix.Flistxattr(src, names)
	if errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := unix.Fremovexattr(dst, acl); err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	data := make([]byte, 64<<10)
	for name := range strings.SplitSeq(string(names[:n]), "\x00") {
		if name != acl && !strings.HasPrefix(name, "user.") && name != "security.selinux" {
			continue
		}
		size, err := unix.Fgetxattr(src, name, data)
		if err != nil {
			return err
		}
		if err := unix.Fsetxattr(dst, name, data[:size], 0); err != nil {
			return err
		}
	}
	return nil
}
