package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"google.golang.org/grpc/metadata"
)

const dockerCapability = "nezha-docker"
const dockerReportV2 = 0x444f4302

const defaultDockerSocket = "/var/run/docker.sock"

func directSocket() (string, bool) {
	if socket, ok := os.LookupEnv("NDM_DOCKER_SOCKET"); ok {
		return socket, true
	}
	return defaultDockerSocket, false
}

// When selected, an absent or invalid proxy never falls back to a raw socket.
func discoverySocket() string {
	if loadRuntimeConfig().DisableDocker {
		return ""
	}
	if socket, ok := os.LookupEnv("NDM_DOCKER_PROXY"); ok {
		return socket
	}
	local, explicit := directSocket()
	// Negotiate even if Docker starts later. Watch and List already retry
	// the selected socket with independent, capped exponential backoff.
	if explicit || runtime.GOOS == "linux" {
		return local
	}
	return ""
}

func discoveryOffer(ctx context.Context, socket string) context.Context {
	if filepath.IsAbs(socket) {
		return metadata.AppendToOutgoingContext(ctx, dockerCapability, "2")
	}
	return ctx
}

func discoveryAccepted(header metadata.MD, socket string) bool {
	v := header.Get(dockerCapability)
	return filepath.IsAbs(socket) && len(v) == 1 && v[0] == "2"
}
