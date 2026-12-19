//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nezhahq/agent/pkg/hostfs"
	"golang.org/x/sys/unix"
)

// O_NOFOLLOW alone covers only the last component. Resolve the whole path
// without procfs magic links, while allowing ordinary directory aliases.
func openMCPPath(path string, flags int) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: unix.RESOLVE_NO_MAGICLINKS})
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return openMCPPathByComponent(path, flags)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Kernels without openat2: follow ordinary symlinks by their pinned descriptor,
// not by reopening the name. Never follow a link on a procfs mount.
func openMCPPathByComponent(path string, flags int) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, os.ErrInvalid
	}
	const walk = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	dir, err := unix.Open("/", walk|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { unix.Close(dir) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	links := 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if part == "" || part == "." {
			continue
		}
		if len(parts) == 0 && flags&unix.O_NOFOLLOW != 0 {
			fd, err := unix.Openat(dir, part, flags|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), path), nil
		}
		fd, err := unix.Openat(dir, part, walk, 0)
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return nil, err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			unix.Close(dir)
			dir = fd
		case unix.S_IFLNK:
			links++
			var fs unix.Statfs_t
			if links > 40 || unix.Fstatfs(fd, &fs) != nil || fs.Type == unix.PROC_SUPER_MAGIC {
				unix.Close(fd)
				return nil, unix.ELOOP
			}
			var buf [4096]byte
			n, err := unix.Readlinkat(fd, "", buf[:])
			unix.Close(fd)
			if err != nil {
				return nil, err
			}
			if n == len(buf) {
				return nil, unix.ENAMETOOLONG
			}
			target := string(buf[:n])
			if filepath.IsAbs(target) {
				root, err := unix.Open("/", walk|unix.O_DIRECTORY, 0)
				if err != nil {
					return nil, err
				}
				unix.Close(dir)
				dir = root
			}
			parts = append(strings.Split(target, "/"), parts...)
		default:
			unix.Close(fd)
			return nil, unix.ENOTDIR
		}
	}
	fd, err := unix.Openat(dir, ".", flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func mcpPathInfo(path string) (os.FileInfo, error) {
	file, err := openMCPPath(path, unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return file.Stat()
}

// Only our own retained descriptor is used here. DirEntry.Info and Readlink
// through the caller's path could follow a swapped parent after the open.
func mcpListingRoot(dir *os.File) (*os.Root, error) {
	return os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(dir.Fd())))
}

func verifyMCPParent(anchor *hostfs.Anchor) error {
	dir, err := openMCPPath(anchor.AncestorPath(), unix.O_DIRECTORY|unix.O_PATH)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	retained, err := anchor.NativeDirectory().Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, retained) {
		return hostfs.ErrHandleMismatch
	}
	return nil
}
