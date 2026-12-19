package main

import (
	"fmt"
	"github.com/nezhahq/agent/pkg/hostfs"
	"golang.org/x/sys/windows"
	"os"
)

func mcpEntryLockKey(anchor *hostfs.Anchor) (string, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(anchor.NativeDirectory().Fd()), &info); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d:%d/%s", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, anchor.FinalName()), nil
}
func checkReplacementOwner(*hostfs.Anchor, os.FileInfo) error { return nil }
