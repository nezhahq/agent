//go:build !linux

package main

import "os"

func taskOutputPipe() (*os.File, *os.File, error) { return os.Pipe() }
