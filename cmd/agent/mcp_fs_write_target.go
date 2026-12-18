package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/hostfs"
)

var (
	errNotARegularFile      = errors.New("path is not a regular file")
	errInvalidWriteMode     = errors.New("invalid mode: specify explicit octal permissions between 0000 and 0777")
	errIfMatchTooLarge      = errors.New("if_match precondition failed: file exceeds 100MiB")
	errUploadDigestMismatch = errors.New("sha256 mismatch")
)

func writeTargetError(err error) string {
	for _, public := range []error{errNotARegularFile, errInvalidWriteMode, errIfMatchTooLarge, errUploadDigestMismatch, hostfs.ErrIfMatchSHA256Missing, hostfs.ErrIfMatchSHA256Mismatch} {
		if errors.Is(err, public) {
			return public.Error()
		}
	}
	return fsErrMsg(err)
}

// Keep both ends of the rename, the metadata, and directory sync on the same
// parent handle. Never retry EXDEV by reopening either name for a copy.
func writeMCPFile(ctx context.Context, path, mode, expected string, createDirs bool, receive func(io.Writer) error) error {
	anchor, err := hostfs.New(path)
	if err != nil {
		return err
	}
	defer anchor.Close()
	if err := verifyMCPParent(anchor); err != nil {
		return err
	}
	if len(anchor.MissingParents()) != 0 {
		if expected != "" {
			return hostfs.ErrIfMatchSHA256Missing
		}
		if !createDirs {
			return os.ErrNotExist
		}
		if err := anchor.EnsureParent(true, 0o755); err != nil {
			return err
		}
	}
	_, initial, err := resolveReplacementMode(anchor, mode)
	if err != nil {
		return err
	}
	if err := checkIfMatchSHA256(anchor, expected); err != nil {
		return err
	}
	key, err := mcpEntryLockKey(anchor)
	if err != nil {
		return err
	}
	root := anchor.Root()
	name := ".mcp-write-" + rand.Text()
	file, err := createMCPReplacement(anchor, name, initial != nil)
	if err != nil {
		return err
	}
	original, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	closed, committed := false, false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		if !committed && sameWriteEntry(root, name, original) {
			_ = root.Remove(name)
		}
	}()
	return receiveThenCommitWithContext(ctx, key, func() error {
		return receive(file)
	}, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// A concurrent editor may have replaced the file or restricted its
		// permissions while we were receiving data. Use the current metadata.
		permissions, replaced, err := resolveReplacementMode(anchor, mode)
		if err != nil {
			return err
		}
		if err := checkIfMatchSHA256(anchor, expected); err != nil {
			return err
		}
		if err := keepReplacedFileOwner(file, replaced); err != nil {
			return err
		}
		if replaced != nil {
			source, err := anchor.OpenRegular()
			if err != nil {
				return err
			}
			defer source.Close()
			info, err := source.Stat()
			if err != nil {
				return err
			}
			if !os.SameFile(replaced, info) {
				return hostfs.ErrFinalTargetChanged
			}
			if err := copyReplacementMetadata(source, file); err != nil {
				return err
			}
		}
		if err := file.Chmod(permissions); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
		closed = true
		if err := file.Close(); err != nil {
			return err
		}
		if !sameWriteEntry(root, name, original) {
			return hostfs.ErrFinalTargetChanged
		}
		// Receiving the last chunk is not permission to commit a cancelled upload.
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := root.Rename(name, anchor.FinalName()); err != nil {
			return err
		}
		committed = true
		return fsyncDir(anchor)
	})
}

func sameWriteEntry(root *os.Root, name string, original os.FileInfo) bool {
	info, err := root.Lstat(name)
	return err == nil && os.SameFile(info, original)
}

func checkIfMatchSHA256(anchor *hostfs.Anchor, expected string) error {
	if expected == "" {
		return nil
	}
	current, err := sha256OfFile(anchor)
	if err != nil {
		return err
	}
	if current != expected {
		return hostfs.ErrIfMatchSHA256Mismatch
	}
	return nil
}

func sha256OfFile(anchor *hostfs.Anchor) (string, error) {
	file, err := anchor.OpenRegular()
	if err != nil {
		var target *hostfs.FinalTargetTypeError
		if errors.As(err, &target) {
			if target.Actual == hostfs.FinalTargetAbsent {
				return "", hostfs.ErrIfMatchSHA256Missing
			}
			return "", errNotARegularFile
		}
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	// Reject oversized sparse files before reading, and also bound growth
	// after Stat. Hashing must never consume more than the transfer budget.
	if info.Size() > model.MCPFsTransferMaxSize {
		return "", errIfMatchTooLarge
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(file, model.MCPFsTransferMaxSize+1))
	if err != nil {
		return "", err
	}
	if n > model.MCPFsTransferMaxSize {
		return "", errIfMatchTooLarge
	}
	if n != info.Size() || !sameWriteEntry(anchor.Root(), anchor.FinalName(), info) {
		return "", hostfs.ErrIfMatchSHA256Mismatch
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
