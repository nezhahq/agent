package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"strings"
	"testing"
	"time"
)

func TestDockerNetworkPatch(t *testing.T) {
	var s dockerSender
	r := dockerdiscovery.Container{ID: "a", Name: "one", Image: "web", Mode: "host", Ports: "[]"}
	sample := func() *pb.DockerReport {
		return reportFrame(t, s.sample([]dockerdiscovery.Container{r}, time.Now(), false))
	}
	if sample().Rows[0].NetworkMode != "host" {
		t.Fatal("missing mode")
	}
	r.Mode = "bridge"
	if sample().Rows[0].NetworkMode != "bridge" {
		t.Fatal("lost mode")
	}
	r.Ports = `[{"d":80,"y":"tcp"}]`
	if sample().Rows[0].Bindings.Ports[0].PrivatePort != 80 {
		t.Fatal("lost ports")
	}
	r.Name = "renamed"
	if len(sample().Rows) > 0 {
		t.Fatal("redundant ports")
	}
	rows := make([]dockerdiscovery.Container, 512)
	for i := range rows {
		rows[i].Ports = dockerdiscovery.Ports("[" + strings.Repeat(`{"d":80,"y":"tcp"},`, 63) + `{"d":81,"y":"tcp"}]`)
	}
	frame := s.sample(rows, time.Now(), true)
	if !frame.Successful || len(frame.Payload) > 512<<10 || !reportFrame(t, frame).Rows[511].Bindings.Limited {
		t.Fatal("report limit")
	}
}
