package main

import (
	"encoding/json"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"

	"strings"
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
	data := s.sample(rows, now, false).Data
	if strings.Count(data, "repo:2") != 2 || rows[1] != b {
		t.Fatal(data)
	}
	updated := b
	updated.Health = "healthy"
	data = s.sample([]dockerdiscovery.Container{a, updated}, now, false).Data
	if !json.Valid([]byte(data)) || strings.Contains(data, "repo:2") {
		t.Fatal(data)
	}
	updated.Started = 1710000000
	if !strings.Contains(s.sample([]dockerdiscovery.Container{a, updated}, now, false).Data, "1710000000") {
		t.Fatal("lost start")
	}
}
