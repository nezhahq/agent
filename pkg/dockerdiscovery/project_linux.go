package dockerdiscovery

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var projectName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]*$")

type projectFile struct {
	path              string
	before, after     []byte
	source, directory os.FileInfo
	lock              *os.File
	readOnly          bool
}

func (f *projectFile) revision() string {
	st := f.source.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s:%d:%d:%v:%s", f.path, st.Dev, st.Ino, st.Ctim, f.before)))
}

func localProjectPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == "/" ||
		strings.ContainsAny(path, "\x00\r\n,") || strings.Contains(path, "\uFFFD") {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
	default:
		return false
	}
	root, set := os.LookupEnv("NDM_COMPOSE_ROOT")
	return !set || filepath.IsAbs(root) && root != "/" && filepath.Clean(root) == root && strings.HasPrefix(path, root+"/")
}

// Walk from / without following links, even if an ancestor changes between
// checks. Only root-owned sticky ancestors may be shared (e.g. /tmp).
func projectDir(dir string, readOnly bool) *os.File {
	if dir == "/" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil
	}
	const flags = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags|unix.O_PATH, 0)
	if err != nil {
		return nil
	}
	parts := strings.Split(dir[1:], "/")
	for i, part := range parts {
		leaf := i == len(parts)-1
		mode := unix.O_PATH
		if leaf {
			mode = unix.O_RDONLY
		}
		next, err := unix.Openat(fd, part, flags|mode, 0)
		unix.Close(fd)
		if err != nil {
			return nil
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || leaf && (st.Mode&0500 != 0500 || !readOnly && st.Mode&0200 == 0) ||
			int(st.Uid) != os.Geteuid() && (leaf || st.Uid != 0) ||
			st.Mode&0022 != 0 && (leaf || st.Uid != 0 || st.Mode&unix.S_ISVTX == 0) {
			unix.Close(fd)
			return nil
		}
	}
	// Network and pseudo-filesystems do not establish a local source.
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) == nil && (readOnly || fs.Flags&unix.ST_RDONLY == 0) {
		switch uint32(fs.Type) {
		case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC:
			return os.NewFile(uintptr(fd), dir)
		}
	}
	unix.Close(fd)
	return nil
}

func sameProjectSource(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) &&
		a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}

// Atomic replacement cannot silently discard ACLs, security labels or
// other extended attributes. Unknown attribute support is not permission.
func plainFile(fd int) bool {
	n, err := unix.Flistxattr(fd, nil)
	return err == unix.ENOTSUP || err == nil && n == 0
}

func openProject(path string, readOnly bool) *projectFile {
	f := &projectFile{path: path, readOnly: readOnly}
	f.before = f.read()
	if f.before == nil {
		return nil
	}
	return f
}

func (f *projectFile) read() []byte {
	if !localProjectPath(f.path) {
		return nil
	}
	dir := projectDir(filepath.Dir(f.path), f.readOnly)
	if dir == nil {
		return nil
	}
	defer dir.Close()
	parent, err := dir.Stat()
	if err != nil || f.directory != nil && !os.SameFile(parent, f.directory) {
		return nil
	}
	base := filepath.Base(f.path)
	var st unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil
	}
	// A single-file bind mount cannot be replaced by renaming a sibling.
	// NO_XDEV detects it even when both mount points use the same device.
	fd, err := unix.Openat2(int(dir.Fd()), base, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil
	}
	in := os.NewFile(uintptr(fd), base)
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&^0244 != 0400 || !f.readOnly && info.Mode()&0200 == 0 ||
		info.Size() > maxEditBytes || f.source != nil && !sameProjectSource(f.source, info) {
		return nil
	}
	src := info.Sys().(*syscall.Stat_t)
	if src.Dev != st.Dev || src.Ino != st.Ino || int(src.Uid) != os.Geteuid() || src.Nlink != 1 || !plainFile(fd) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(in, 65537))
	if err != nil || int64(len(data)) != info.Size() {
		return nil
	}
	current, err := os.Lstat(f.path)
	if err != nil || !sameProjectSource(info, current) {
		return nil
	}
	f.directory, f.source = parent, info
	return data
}

func (f *projectFile) matches(expected []byte) bool {
	data := f.read()
	return data != nil && bytes.Equal(data, expected)
}

func (f *projectFile) release() {
	if f.lock != nil {
		f.lock.Close()
		f.lock = nil
	}
}

// flock coordinates cooperating writers only. Re-check the original again
// just before committing, with both names relative to the locked directory.
func (f *projectFile) swap(undo bool) bool {
	if f.readOnly {
		return false
	}
	old, next := f.before, f.after
	if undo {
		if f.lock == nil {
			return false
		}
		old, next = next, old
	} else {
		if f.lock != nil {
			return false
		}
		dir := projectDir(filepath.Dir(f.path), f.readOnly)
		if dir == nil {
			return false
		}
		fi, err := dir.Stat()
		if err != nil || !os.SameFile(fi, f.directory) || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			dir.Close()
			return false
		}
		f.lock = dir
	}
	if len(next) == 0 || len(next) > maxEditBytes || !f.matches(old) {
		return false
	}
	dirfd, name := int(f.lock.Fd()), ".ndm-"+rand.Text()
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return false
	}
	tmp := os.NewFile(uintptr(fd), name)
	defer tmp.Close()
	defer unix.Unlinkat(dirfd, name, 0)
	src := f.source.Sys().(*syscall.Stat_t)
	if _, err := tmp.Write(next); err != nil || tmp.Chown(-1, int(src.Gid)) != nil || tmp.Chmod(f.source.Mode().Perm()) != nil ||
		!plainFile(fd) || tmp.Sync() != nil || !f.matches(old) || unix.Renameat(dirfd, name, dirfd, filepath.Base(f.path)) != nil {
		return false
	}
	// Rename updates ctime. Keep the descriptor identity even if the path
	// changes before the caller's mandatory post-commit verification.
	if info, err := tmp.Stat(); err == nil {
		f.source = info
	}
	return true
}
