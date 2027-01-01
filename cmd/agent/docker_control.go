package main

import (
	"net"
	"os"
	"runtime"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/protobuf/proto"
)

const controlType = 0x444f4303

// Use the transport snapshot bound to this connection, never a later reload.
func protectedControl(c connectionConfigTuple) bool {
	host, _, _ := net.SplitHostPort(c.Server)
	return !c.InsecureTLS && (c.TLS || net.ParseIP(host).IsLoopback())
}

func controlReason(o dockerOffer) string {
	config := loadRuntimeConfig()
	if config.DisableCommandExecute {
		return "commands_disabled"
	}
	if _, proxy := os.LookupEnv("NDM_DOCKER_PROXY"); proxy {
		return "proxy"
	}
	if !o.protected {
		return "agent_transport"
	}
	values := o.header.Get("nezha-docker-control")
	socket, _ := directSocket()
	if config.DisableDocker || config.DisableDockerControl || runtime.GOOS != "linux" || o.socket != socket ||
		!discoveryAccepted(o.header, o.socket) || len(values) != 1 || values[0] != "1" {
		return "read_only"
	}
	return ""
}

func controlEnabled(o dockerOffer) bool { return controlReason(o) == "" }

func (d *dockerSession) manage(tasks *requestTaskSession, o dockerOffer, dirty chan<- struct{}) {
	var controller dockerdiscovery.Controller
	ctx := tasks.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case cmd := <-d.ops:
			in := dockerdiscovery.DockerRequest{
				Request: cmd.Request, Expires: cmd.Expires,
				DockerOperation: dockerdiscovery.DockerOperation{
					Action: cmd.Action, ID: cmd.Id, Name: cmd.Name,
					File: int(cmd.File), YAML: cmd.Yaml, Revision: cmd.Revision, Token: cmd.Token, Confirm: cmd.Confirm,
				},
			}
			reply := controller.Handle(ctx, o.socket, in, func() bool { return cmd.Value == "" && cmd.Old == 0 && controlEnabled(o) })
			if ctx.Err() != nil {
				return
			}
			payload, err := proto.Marshal(&pb.DockerResponse{
				Request: reply.Request, Code: reply.Code, Token: reply.Token, Before: reply.Before, After: reply.After, Reason: reply.Reason,
				Compose: reply.Compose, WorkDir: reply.WorkDir, Service: reply.Service, Files: reply.Files, Replicas: int32(reply.Replicas),
				Yaml: reply.YAML, Revision: reply.Revision, Project: reply.Project, Affected: reply.Affected, Added: reply.Added, Removed: reply.Removed,
			})
			if err != nil || len(payload) > dockerdiscovery.MaxControl {
				continue
			}
			if tasks.Send(&pb.TaskResult{Type: controlType, Payload: payload, Successful: true}) != nil {
				return
			}
			// A preview does not change the inventory. Reconcile actual
			// attempts with the same coalesced hint as a Docker event.
			if reply.Code == "source" || reply.Code == "preview" || reply.Code == "refused" || reply.Code == "conflict" {
				continue
			}
			select {
			case dirty <- struct{}{}:
			default:
			}
		}
	}
}
