// Package dockerdiscovery reads container lists and event hints over a local socket.
package dockerdiscovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const maxBody = 4 << 20

var errUnavailable = errors.New("container list unavailable")

var ErrEngine = errors.New("engine socket unavailable")
var ErrLimit = errors.New("container inventory limit exceeded")
var errSocket = errors.New("collector socket unavailable")

type Container struct {
	Compose  bool   `json:"o"`
	Crash    bool   `json:"x,omitempty"`
	Restarts string `json:"r,omitempty"`
	Mode     string `json:"m,omitempty"`
	Ports    Ports  `json:"p,omitempty"`
	Created  int64  `json:"c,omitempty"`
	Started  int64  `json:"t,omitempty"`

	ID     string `json:"i"`
	Name   string `json:"n"`
	Image  string `json:"g"`
	State  string `json:"s"`
	Health string `json:"h,omitempty"`
}

// Bound byte lengths before matching. Counted repetitions expand into large
// regexp programs during initialization, even with discovery disabled.
var (
	idPattern    = regexp.MustCompile("^[a-f0-9]+$")
	namePattern  = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
	imagePattern = regexp.MustCompile("^[a-zA-Z0-9_./:@+\\[\\]-]+$")
	statePattern = regexp.MustCompile("^(created|restarting|running|removing|paused|exited|dead)$")
)

func validID(id string) bool { return len(id) == 64 && idPattern.MatchString(id) }

// Neither operation follows redirects or consults HTTP proxy variables.
func localClient(socket string) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
			ResponseHeaderTimeout: 4 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
}

// A failed connection to the proxy itself never proves engine failure.
func EngineDown(err error, proxy bool) bool {
	if proxy {
		return err == ErrEngine
	}
	return err == errSocket
}

func List(ctx context.Context, socket string) ([]Container, error) {
	if !filepath.IsAbs(socket) {
		return nil, errUnavailable
	}
	client := localClient(socket)
	client.Timeout = 4 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, errUnavailable
	}
	resp, err := client.Do(req)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, errSocket
	}
	if err != nil {
		return nil, errUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == 503 && resp.Header.Get("X-Ndm-Engine") == "offline" {
		return nil, ErrEngine
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errUnavailable
	}
	return decode(resp.Body)
}

func decode(body io.Reader) ([]Container, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBody+1))
	if len(data) > maxBody {
		return nil, ErrLimit
	}
	if err != nil {
		return nil, errUnavailable
	}
	var rows []struct {
		Created                  int64
		ID, Image, State, Status string

		Compose bool
		Labels  struct {
			Project string `json:"com.docker.compose.project"`
			Service string `json:"com.docker.compose.service"`
			Files   string `json:"com.docker.compose.project.config_files"`
			Dir     string `json:"com.docker.compose.project.working_dir"`
		}
		Names      []string
		Ports      json.RawMessage
		HostConfig struct{ NetworkMode string }
	}
	if json.Unmarshal(data, &rows) != nil || rows == nil {
		return nil, errUnavailable
	}
	if len(rows) > 512 {
		return nil, ErrLimit
	}
	containers := make([]Container, 0, len(rows))
	ids, names := map[string]bool{}, map[string]bool{}
	for _, row := range rows {
		if len(row.Names) == 0 {
			return nil, errUnavailable
		}
		name := strings.TrimPrefix(row.Names[0], "/")
		if !validID(row.ID) || len(name) > 255 || len(row.Image) > 512 || !namePattern.MatchString(name) || !imagePattern.MatchString(row.Image) || !statePattern.MatchString(row.State) || ids[row.ID] || names[name] {
			return nil, errUnavailable
		}
		ids[row.ID], names[name] = true, true
		c := Container{Compose: row.Compose || row.Labels.Project != "" || row.Labels.Service != "" || row.Labels.Files != "" || row.Labels.Dir != "", Mode: mode(row.HostConfig.NetworkMode), Ports: bindings(row.Ports), ID: row.ID, Name: name, Image: row.Image, State: row.State}
		if row.Created > 0 && row.Created <= 253402300799 {
			c.Created = row.Created
		}
		switch {
		case strings.HasSuffix(row.Status, "(healthy)"):
			c.Health = "healthy"
		case strings.HasSuffix(row.Status, "(unhealthy)"):
			c.Health = "unhealthy"
		case strings.HasSuffix(row.Status, "(health: starting)"):
			c.Health = "starting"
		}
		containers = append(containers, c)
	}
	return containers, nil
}
