package main

import (
	"encoding/json"
	"net"
	"os"
	"runtime"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
)

const controlType = 0x444f4303

// Use the transport snapshot bound to this connection, never a later reload.
func protectedControl(c connectionConfigTuple) bool {
	host, _, _ := net.SplitHostPort(c.Server)
	return !c.InsecureTLS && (c.TLS || net.ParseIP(host).IsLoopback())
}

func controlEnabled(o dockerOffer) bool {
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	values := o.header.Get("nezha-docker-control")
	socket, _ := directSocket()
	return o.protected && runtime.GOOS == "linux" && !proxy && o.socket == socket &&
		discoveryAccepted(o.header, o.socket) &&
		len(values) == 1 && values[0] == "1" && !loadRuntimeConfig().DisableCommandExecute
}
func (d *dockerSession) manage(tasks *requestTaskSession, o dockerOffer, dirty chan<- struct{}) {
	var controller dockerdiscovery.Controller
	ctx := tasks.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case raw := <-d.ops:
			result := controller.Handle(ctx, o.socket, raw, func() bool { return controlEnabled(o) })
			if tasks.Send(&pb.TaskResult{Type: controlType, Data: result, Successful: true}) != nil {
				return
			}
			// A preview does not change the inventory. Reconcile actual
			// attempts with the same coalesced hint as a Docker event.
			var reply struct{ Code string }
			if json.Unmarshal([]byte(result), &reply) == nil && (reply.Code == "source" || reply.Code == "preview" || reply.Code == "refused" || reply.Code == "conflict") {
				continue
			}
			select {
			case dirty <- struct{}{}:
			default:
			}
		}
	}
}
