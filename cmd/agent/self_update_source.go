package main

import (
	"fmt"
	"io"
	"strings"
)

// updateRepo is the GitHub repository ("owner/repo") the agent updates itself
// from. It is injected at build time, e.g.
//
//	-X main.updateRepo=owner/nezha-agent
//
// (.goreleaser.yml fills it from NZ_AGENT_UPDATE_REPO). When it is empty the
// upstream behavior is kept: nezhahq/agent on GitHub, with the AtomGit mirror
// for users in mainland China or when explicitly configured.
var updateRepo string

const (
	upstreamUpdateRepo = "nezhahq/agent"
	atomGitUpdateRepo  = "naiba/nezha-agent"
)

type updateSourceKind int

const (
	updateSourceGitHub updateSourceKind = iota
	updateSourceAtomGit
)

type updateSource struct {
	kind updateSourceKind
	repo string
}

// selectUpdateSource decides where doSelfUpdate looks for new releases.
//
// A custom repository injected at build time only exists on GitHub, so it
// always wins and the AtomGit mirror (which carries upstream releases) is
// skipped. Without it the upstream selection order is preserved.
//
// The Gitee mirror is retired and no longer receives releases. Agents whose
// config still sets use_gitee_to_upgrade are sent to AtomGit, so they keep
// updating from a mirror reachable in mainland China.
func selectUpdateSource(customRepo string, config updateConfigTuple, countryCode string) updateSource {
	if repo := strings.TrimSpace(customRepo); repo != "" {
		return updateSource{kind: updateSourceGitHub, repo: repo}
	}
	if config.useAtomGitToUpgrade || config.useGiteeToUpgrade || countryCode == "cn" {
		return updateSource{kind: updateSourceAtomGit, repo: atomGitUpdateRepo}
	}
	return updateSource{kind: updateSourceGitHub, repo: upstreamUpdateRepo}
}

// effectiveUpdateRepo describes the self-update source compiled into this
// binary. An injected repository is printed verbatim so release pipelines can
// compare it exactly against the value they meant to inject; a misspelled
// ldflags target leaves updateRepo empty and the comparison fails.
func effectiveUpdateRepo() string {
	if repo := strings.TrimSpace(updateRepo); repo != "" {
		return repo
	}
	return upstreamUpdateRepo + " (default; AtomGit mirror may be used)"
}

// printUpdateRepo backs the hidden, offline "update-repo" command.
func printUpdateRepo(w io.Writer) error {
	_, err := fmt.Fprintln(w, effectiveUpdateRepo())
	return err
}
