package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"strings"
	"testing"
	"time"
)

func TestDockerNetworkPatch(t *testing.T) {
	var s dockerSender
	r := dockerdiscovery.Container{ID: "a", Name: "one", Image: "web", Mode: "host", Ports: "[]"}
	sample := func() string { return s.sample([]dockerdiscovery.Container{r}, time.Now(), false).Data }
	if !strings.Contains(sample(), "host") {
		t.Fatal("missing mode")
	}
	r.Mode = "bridge"
	if !strings.Contains(sample(), `"u":`) {
		t.Fatal("lost mode")
	}
	r.Ports = `[{"d":80,"y":"tcp"}]`
	if !strings.Contains(sample(), `"d":80`) {
		t.Fatal("lost ports")
	}
	r.Name = "renamed"
	if strings.Contains(sample(), `"d":80`) {
		t.Fatal("redundant ports")
	}
	rows := make([]dockerdiscovery.Container, 512)
	for i := range rows {
		rows[i].Ports = dockerdiscovery.Ports("[" + strings.Repeat(`{"d":80,"y":"tcp"},`, 63) + `{"d":81,"y":"tcp"}]`)
	}
	frame := s.sample(rows, time.Now(), true)
	if !frame.Successful || len(frame.Data) > 512<<10 || !strings.Contains(frame.Data, `"limit"`) {
		t.Fatal("report limit")
	}
}
