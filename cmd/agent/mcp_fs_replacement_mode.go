package main

import (
	"errors"
	"os"
	"strconv"

	"github.com/nezhahq/agent/pkg/hostfs"
)

// Resolve permissions on the anchored entry, not on a potentially stale path.
// A missing file defaults to 0644; a failed stat must never have that effect.
func resolveReplacementMode(anchor *hostfs.Anchor, requestedMode string) (os.FileMode, os.FileInfo, error) {
	info, err := anchor.Root().Lstat(anchor.FinalName())
	mode := os.FileMode(0o644)
	switch {
	case errors.Is(err, os.ErrNotExist):
		info = nil
	case err != nil:
		return 0, nil, err
	case !info.Mode().IsRegular():
		return 0, nil, errNotARegularFile
	default:
		if err := checkReplacementOwner(anchor, info); err != nil {
			return 0, nil, err
		}
		// Never propagate privilege bits to newly supplied content. Require an
		// explicit ordinary mode instead of silently changing a privileged file.
		if requestedMode == "" && info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return 0, nil, errInvalidWriteMode
		}
		mode = info.Mode().Perm()
	}
	if requestedMode != "" {
		parsed, err := strconv.ParseUint(requestedMode, 8, 32)
		if err != nil || parsed > 0777 {
			return 0, nil, errInvalidWriteMode
		}
		mode = os.FileMode(parsed).Perm()
	}
	return mode, info, nil
}
