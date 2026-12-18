//go:build !unix || aix

package fm

import (
	"fmt"
	"os"
)

func openDownloadFile(path string) (downloadFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("classify download file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, &UnsupportedDownloadFileError{Path: path, Mode: info.Mode()}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open download file: %w", err)
	}
	return file, nil
}

func openUploadFile(path string) (*os.File, error) {
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0666)
	if err != nil {
		return nil, err
	}
	return prepareUploadFile(f)
}
