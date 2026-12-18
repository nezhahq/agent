//go:build windows

package main

import (
	"github.com/nezhahq/agent/pkg/hostfs"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"unsafe"
)

// Windows access is governed by the DACL, not the Unix mode bits. Acquire
// WRITE_DAC on the original creation handle; do not reopen a temporary name.
func createMCPReplacement(anchor *hostfs.Anchor, name string, existing bool) (*os.File, error) {
	object, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(anchor.NativeDirectory().Fd()), ObjectName: object, Attributes: windows.OBJ_CASE_INSENSITIVE}
	if existing {
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;OW)")
		if err != nil {
			return nil, err
		}
		attributes.SecurityDescriptor = sd
	}
	var status windows.IO_STATUS_BLOCK
	var h windows.Handle
	err = windows.NtCreateFile(&h, windows.FILE_GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func keepReplacedFileOwner(*os.File, os.FileInfo) error { return nil }

func copyReplacementMetadata(source, dest *os.File) error {
	defer runtime.KeepAlive(source)
	defer runtime.KeepAlive(dest)
	sd, err := windows.GetSecurityInfo(windows.Handle(source.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// Protect the copied ACL against re-inheritance while installing it.
	return windows.SetSecurityInfo(windows.Handle(dest.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
