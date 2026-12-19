package main

import (
	"github.com/blang/semver"
	"github.com/nezhahq/go-github-selfupdate/selfupdate"
	"sync/atomic"
)

var updateInProgress atomic.Bool

type releaseUpdater interface {
	DetectLatest(string) (*selfupdate.Release, bool, error)
	UpdateTo(*selfupdate.Release, string) error
}

// Detect and install the same release. UpdateSelf checks equality only, so a
// lagging mirror could otherwise downgrade even a scheduled update.
func installNewerRelease(updater releaseUpdater, repo, path string, current semver.Version) (*selfupdate.Release, error) {
	release, found, err := updater.DetectLatest(repo)
	if err != nil || !found || release == nil || !release.Version.GT(current) {
		return nil, err
	}
	if err := updater.UpdateTo(release, path); err != nil {
		return nil, err
	}
	return release, nil
}
