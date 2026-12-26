package main

import (
	"errors"
	"testing"

	"github.com/blang/semver/v4"
	"github.com/nezhahq/go-github-selfupdate/selfupdate"
)

type observedReleaseUpdater struct {
	release, installed *selfupdate.Release
	err                error
}

func (u *observedReleaseUpdater) DetectLatest(string) (*selfupdate.Release, bool, error) {
	return u.release, u.release != nil, u.err
}
func (u *observedReleaseUpdater) UpdateTo(r *selfupdate.Release, _ string) error {
	u.installed = r
	return nil
}
func TestInstallOnlyNewerRelease(t *testing.T) {
	current := semver.MustParse("2.0.0")
	for _, tag := range []string{"1.9.0", "2.0.0", "2.1.0"} {
		r := &selfupdate.Release{Version: semver.MustParse(tag)}
		u := &observedReleaseUpdater{release: r}
		got, err := installNewerRelease(u, "repo", "agent", current)
		if err != nil || got != u.installed || (got == r) != (tag == "2.1.0") {
			t.Fatalf("%s: installed=%v err=%v", tag, u.installed, err)
		}
	}
	failed := &observedReleaseUpdater{err: errors.New("offline")}
	if got, err := installNewerRelease(failed, "repo", "agent", current); err != failed.err || got != nil || failed.installed != nil {
		t.Fatal("failed check should not install")
	}
}
