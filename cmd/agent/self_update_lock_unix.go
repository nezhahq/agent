//go:build unix && !aix

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func openUpdateLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0600)
}

func tryLockUpdateFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
