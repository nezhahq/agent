package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"strings"
	"testing"
	"time"
)

func TestDockerCompactPortAndPatch(t *testing.T) {
	var s dockerSender
	row := dockerdiscovery.Container{ID: strings.Repeat("a", 64), Name: "app", State: "running", Image: "app:1", Ports: `[{"a":"127.0.0.1","u":8080,"d":80,"y":"tcp"}]`}
	full := reportFrame(t, s.sample([]dockerdiscovery.Container{row}, time.Now(), false))
	p := full.Rows[0].Bindings.Ports[0]
	if p.Ip != "127.0.0.1" || p.PrivatePort != 80 || p.PublicPort != 8080 || p.Type != "tcp" {
		t.Fatal(p)
	}
	row.State = "exited"
	if patch := reportFrame(t, s.sample([]dockerdiscovery.Container{row}, time.Now(), false)); patch.Edits[0].State != "exited" || len(patch.Rows) > 0 {
		t.Fatal(patch)
	}
}
