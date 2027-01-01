package dockerdiscovery

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type scriptedEngine func(*http.Request) (int, any)

func (s scriptedEngine) RoundTrip(r *http.Request) (*http.Response, error) {
	status, v := s(r)
	if status == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(b)))}, nil
}

func TestControlHealthWindow(t *testing.T) {
	for _, tc := range []struct {
		mode, want    string
		starts, stops int
	}{
		{"late", "done", 1, 0}, {"starting", "uncertain", 1, 0}, {"unhealthy", "reverted", 1, 1}, {"disconnected", "uncertain", 1, 0}, {"slow-stop", "done", 0, 1},
		{"first-start", "uncertain", 1, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				id := strings.Repeat("a", 64)
				x := change{DockerOperation: DockerOperation{Action: "start", ID: id, Name: "web"}}
				x.info.State.Status = "exited"
				if tc.mode == "first-start" {
					x.info.State.Status = "created"
				}
				if tc.mode == "slow-stop" {
					x.Action = "stop"
					x.info.State.Status = "running"
				}
				start := time.Now()
				var starts, stops int
				h := scriptedEngine(func(r *http.Request) (int, any) {
					switch {
					case strings.HasSuffix(r.URL.Path, "/start"):
						starts++
						return 204, nil
					case strings.HasSuffix(r.URL.Path, "/stop"):
						stops++
						if tc.mode == "slow-stop" {
							time.Sleep(7 * time.Second)
							return 0, nil
						}
						return 204, nil
					}
					if tc.mode == "disconnected" {
						return 0, nil
					}
					state, health := "running", "starting"
					if tc.mode == "late" && time.Since(start) >= 6*time.Second {
						health = "healthy"
					}
					if tc.mode == "unhealthy" || tc.mode == "first-start" {
						health = "unhealthy"
					}
					if stops > 0 && (tc.mode != "slow-stop" || starts == 0 && time.Since(start) >= 8*time.Second) {
						state = "exited"
					}
					return 200, map[string]any{"Id": id, "Name": "/web", "State": map[string]any{"Status": state, "Health": map[string]string{"Status": health}}}
				})
				ctx, cancel := context.WithTimeout(t.Context(), 36*time.Second)
				defer cancel()
				result := x.apply(engine{&http.Client{Transport: h}, ctx, func() bool { return true }})
				if result != tc.want || stops != tc.stops || starts != tc.starts || ctx.Err() != nil {
					t.Fatal(result, stops, starts, time.Since(start))
				}
			})
		})
	}
}

func TestControlLostUpdateDoesNotClobber(t *testing.T) {
	for _, tc := range []struct {
		status         int
		observed, want string
	}{{0, "no", "uncertain"}, {0, "on-failure", "uncertain"}, {0, "always", "uncertain"}, {409, "always", "conflict"}} {
		id := strings.Repeat("a", 64)
		x := change{DockerOperation: DockerOperation{Action: "policy", Value: "always", Name: "web", ID: id}}
		x.info.HostConfig.RestartPolicy.Name = "no"
		x.info.State.Status = "exited"
		calls := 0
		observed := "no"
		h := scriptedEngine(func(r *http.Request) (int, any) {
			if r.Method == "POST" {
				calls++
				if calls == 1 {
					observed = tc.observed // A second writer completed this change.
					return tc.status, nil
				}
				observed = "no"
				return http.StatusOK, struct{}{}
			}
			return 200, map[string]any{"Id": id, "Name": "/web", "State": map[string]string{"Status": "exited"}, "HostConfig": map[string]policy{"RestartPolicy": {Name: observed}}}
		})
		result := x.apply(engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }})
		if result != tc.want || calls != 1 || observed != tc.observed {
			t.Fatal(tc, result, calls, observed)
		}
	}
}
