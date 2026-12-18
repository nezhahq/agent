//go:build !linux && !windows

package main

import "os"

// POSIX owner and permission bits are applied by the common writer.
func copyReplacementMetadata(source, dest *os.File) error { return nil }
