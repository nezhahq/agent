package main

import "errors"

// The file is a stable rendezvous point, not a marker of ownership. Never
// unlink it: a new inode could be locked while another updater holds the old one.
// The OS releases the lock even when the owner dies without running defers.
func acquireSelfUpdateLock(executable string) (func(), error) {
	file, err := openUpdateLockFile(executable + ".update.lock")
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("update lock must be a regular file")
	}
	if err == nil {
		err = tryLockUpdateFile(file)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}
