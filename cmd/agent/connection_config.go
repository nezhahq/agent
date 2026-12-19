package main

import (
	"crypto/tls"
	"log"
	"net"
	"strings"

	"github.com/nezhahq/agent/model"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type connectionConfigTuple struct {
	Server      string
	authority   string
	snapshot    *model.AgentConfig
	TLS         bool
	InsecureTLS bool
	Auth        *model.AuthHandler
}

func loadConnectionConfigTuple() connectionConfigTuple {
	// Load once: transport and per-RPC credentials must belong to one generation,
	// otherwise a plaintext connection could receive a newly rotated secret.
	config := loadRuntimeConfig()
	server, authority := config.Server, ""
	// The Windows Go resolver may forward localhost to configured DNS.
	// Pin the dial target only; retain localhost for TLS and HTTP/2 authority.
	endpoint := strings.TrimPrefix(strings.TrimPrefix(server, "dns:///"), "passthrough:///")
	if host, port, err := net.SplitHostPort(endpoint); err == nil && strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		server, authority = net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("localhost", port)
	}
	return connectionConfigTuple{
		snapshot: config, authority: authority,
		Server:      server,
		TLS:         config.TLS,
		InsecureTLS: config.InsecureTLS,
		Auth:        model.NewAuthHandler(config.ClientSecret, config.UUID, config.TLS),
	}
}

func (c connectionConfigTuple) dialOptions() []grpc.DialOption {
	var securityOption grpc.DialOption
	if c.TLS {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.InsecureTLS {
			// InsecureSkipVerify disables TLS certificate verification.
			// This exposes the connection to man-in-the-middle attacks and
			// should only be used in trusted environments or during testing.
			log.Println("WARNING: TLS certificate verification is disabled (insecure_tls=true). Use only in trusted environments.")
			tlsConfig.InsecureSkipVerify = true // #nosec G402 -- user explicitly opted in; logged above
		}
		securityOption = grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig))
	} else {
		securityOption = grpc.WithTransportCredentials(insecure.NewCredentials())
	}
	// Bound metadata and per-stream buffering. A static stream window also
	// disables BDP growth, so give the shared connection its own larger window.
	options := []grpc.DialOption{securityOption, grpc.WithPerRPCCredentials(c.Auth),
		grpc.WithMaxHeaderListSize(64 << 10), grpc.WithStaticStreamWindowSize(256 << 10), grpc.WithStaticConnWindowSize(8 << 20),
		grpc.WithDefaultCallOptions(grpc.MaxRetryRPCBufferSize(0)),
	}
	if c.authority != "" {
		options = append(options, grpc.WithAuthority(c.authority))
	}
	return options
}
