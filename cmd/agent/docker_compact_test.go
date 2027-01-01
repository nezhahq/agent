package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"

	"testing"
	"time"
)

func TestDockerCompact(t *testing.T) {
	a := dockerdiscovery.Container{ID: "a", Name: "a", Image: "repo:2", State: "running"}
	b := a
	b.ID = "b"
	b.Name = "b"
	rows := []dockerdiscovery.Container{a, b}
	var s dockerSender
	now := time.Now()
	full := reportFrame(t, s.sample(rows, now, false))
	if !full.Full || len(full.Rows) != 2 || rows[1] != b {
		t.Fatal(full)
	}
	b.Health = "healthy"
	d := reportFrame(t, s.sample([]dockerdiscovery.Container{a, b}, now, false))
	if len(d.Rows) != 0 || d.Edits[0].Health != "healthy" {
		t.Fatal(d)
	}
	b.Started = 1710000000
	if reportFrame(t, s.sample([]dockerdiscovery.Container{a, b}, now, false)).Edits[0].GetStarted() != b.Started {
		t.Fatal("lost start")
	}
}
