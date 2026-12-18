//go:build unix && !aix

package fm

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openDownloadFile(path string) (downloadFile, error) {
	// Avoid touching devices on the common path. Still classify the actual
	// descriptor, and forbid acquiring a controlling terminal during open.
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, &UnsupportedDownloadFileError{Path: path, Mode: info.Mode()}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open download file: %w", err)
	}
	closeFD := true
	defer func() {
		if closeFD {
			_ = unix.Close(fd)
		}
	}()

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("classify download file: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	{
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			return nil, fmt.Errorf("read download file flags: %w", err)
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags&^unix.O_NONBLOCK); err != nil {
			return nil, fmt.Errorf("restore blocking download file: %w", err)
		}
	}

	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		return nil, fmt.Errorf("wrap download file descriptor: %s", path)
	}
	closeFD = false
	return file, nil
}

func openUploadFile(path string) (*os.File, error) {
	// Do not truncate until the descriptor itself has been validated.
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0666)
	if err != nil {
		return nil, err
	}
	return prepareUploadFile(f)
}
