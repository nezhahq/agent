//go:build !windows

package main

import (
	"github.com/nezhahq/agent/pkg/hostfs"
	"os"
	"syscall"
)

func createMCPReplacement(anchor *hostfs.Anchor, name string, _ bool) (*os.File, error) {
	return anchor.Root().OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// keepReplacedFileOwner 让临时文件沿用被替换文件的属主。agent 通常以 root
// 运行，不处理的话覆盖写会把业务账号的文件悄悄变成 root 所有。
// 不能忽略 chown 失败，否则旧文件的组权限会被授给临时文件的组。
// 必须在 Chmod 之前调用：chown 会清除 setuid/setgid 位。
func keepReplacedFileOwner(replacement *os.File, replaced os.FileInfo) error {
	if replaced == nil {
		return nil
	}
	stat, ok := replaced.Sys().(*syscall.Stat_t)
	if !ok {
		return os.ErrInvalid
	}
	created, err := replacement.Stat()
	if err != nil {
		return err
	}
	if current, ok := created.Sys().(*syscall.Stat_t); ok && current.Uid == stat.Uid && current.Gid == stat.Gid {
		return nil
	}
	return replacement.Chown(int(stat.Uid), int(stat.Gid))
}
