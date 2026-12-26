package main

import (
	"sync/atomic"

	"github.com/blang/semver/v4"
	"github.com/nezhahq/go-github-selfupdate/selfupdate"
)

var updateInProgress atomic.Bool

type releaseUpdater interface {
	DetectLatest(string) (*selfupdate.Release, bool, error)
	UpdateTo(*selfupdate.Release, string) error
}

// Install the exact release we compared. A lagging mirror must never cause a
// downgrade, and a no-op must not trigger a restart.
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
