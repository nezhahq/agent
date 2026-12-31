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
	sample := func() string { return s.sample([]dockerdiscovery.Container{row}, time.Now(), false).Data }
	full := sample()
	if !strings.Contains(full, `"f":[{"o":false,"p":[{"a":"127.0.0.1","u":8080,"d":80,"y":"tcp"}]`) {
		t.Fatal(full)
	}
	row.State = "exited"
	if patch := sample(); !strings.Contains(patch, `"j":`) || !strings.Contains(patch, `"s":"exited"`) {
		t.Fatal(patch)
	}
}
