package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// The handshake belongs to this connection only. Never wrap a disabled stream.
type dockerOffer struct {
	protected bool
	local     *dockerContinuity
	socket    string
	header    metadata.MD
}

func (o *dockerOffer) report(client pb.NezhaServiceClient, ctx context.Context, host *pb.Host) (*pb.Uint64Receipt, error) {
	if !filepath.IsAbs(o.socket) {
		return client.ReportSystemInfo2(ctx, host)
	}
	return client.ReportSystemInfo2(discoveryOffer(ctx, o.socket), host, grpc.Header(&o.header))
}

func (o dockerOffer) context(ctx context.Context) context.Context {
	if !discoveryAccepted(o.header, o.socket) {
		o.local.close()
		return ctx
	}
	ctx = discoveryOffer(ctx, o.socket)

	if reason := controlReason(o); reason != "" {
		return metadata.AppendToOutgoingContext(ctx, "nezha-docker-reason", reason)
	}
	return metadata.AppendToOutgoingContext(ctx, "nezha-docker-control", "1")
}

// Bind before starting either daemon. All results still pass through the
// original requestTaskSession send lock, cancellation and shutdown sequence.
func (o dockerOffer) bind(s *connectionSession, stream pb.NezhaService_RequestTaskClient) *requestTaskSession {
	if !discoveryAccepted(o.header, o.socket) {
		return s.bindRequestTask(stream)
	}
	d := &dockerSession{resync: make(chan struct{}, 1)}
	if controlEnabled(o) {
		d.ops = make(chan *pb.DockerCommand, 1)
	}
	tasks := s.bindRequestTask(&dockerStream{stream, d})

	local := o.local
	if local == nil {
		local = new(dockerContinuity)
	}
	watch := local.acquire(o.socket, d)
	if d.ops != nil {
		// Commands are stream-scoped, but an admitted mutation may need
		// bounded recovery after that stream closes. Never delay reconnect.
		go d.manage(tasks, o, watch.dirty)
	}
	s.startDaemon(func() {
		if o.local == nil {
			defer local.close()
		}
		d.run(tasks, watch)
	})
	return tasks
}

type dockerStream struct {
	pb.NezhaService_RequestTaskClient
	state *dockerSession
}

func (s *dockerStream) Recv() (*pb.Task, error) {
	for {
		task, err := s.NezhaService_RequestTaskClient.Recv()
		if err == nil && task.GetType() == controlType && task.GetId() == 0 {
			var cmd pb.DockerCommand
			if task.Data == "" && len(task.Payload) > 0 && len(task.Payload) <= dockerdiscovery.MaxControl && proto.Unmarshal(task.Payload, &cmd) == nil {
				select {
				case s.state.ops <- &cmd:
				default:
				}
			}
			continue
		}
		if err != nil || task.GetType() != dockerReportV2 || task.GetId() != 0 || task.GetData() != "" {
			return task, err
		}
		select {
		case s.state.resync <- struct{}{}:
		default:
		}
	}
}

func (s *dockerStream) Send(r *pb.TaskResult) error {
	if r.GetType() == model.TaskTypeKeepalive && r.GetData() == "" && len(r.Payload) == 0 {
		r.Payload = s.state.heartbeat(time.Now())
	}
	return s.NezhaService_RequestTaskClient.Send(r)
}
