package main

import "context"

func receiveThenCommitUnderPathLock(path string, receive func() error, commit func() error) error {
	return receiveThenCommitWithContext(context.Background(), path, receive, commit)
}
func receiveThenCommitWithContext(ctx context.Context, path string, receive, commit func() error) error {
	if err := receive(); err != nil {
		return err
	}
	unlock, err := fsPathMu.lockForMutation(ctx, path)
	if err != nil {
		return err
	}
	defer unlock()
	return commit()
}
