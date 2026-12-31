package dockerdiscovery

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const row = `{"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Names":["/api"],"Image":"repo/api:v1","State":"running","Status":"Up 3 seconds (healthy)","Labels":{"com.docker.compose.project.config_files":"/PRIVATE/config.yaml"},"Command":"PRIVATE","Mounts":[{"Source":"PRIVATE"}],"Ports":[{"PublicPort":12345}]}`

func TestDockerList(t *testing.T) {
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/containers/json?all=1" {
			t.Error("unexpected request")
		}
		_, _ = w.Write([]byte("[" + row + "]"))
	}))
	rows, err := List(t.Context(), socket)
	data, _ := json.Marshal(rows)
	if err != nil || len(rows) != 1 || !rows[0].Compose || rows[0].Name != "api" || rows[0].Health != "healthy" || strings.Contains(string(data), "PRIVATE") || strings.Contains(string(data), "12345") {
		t.Fatalf("unexpected list %s %v", data, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := List(ctx, socket); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestDockerRejectUnsafeResponses(t *testing.T) {
	for _, raw := range []string{"null", "{}", "[{}]", "[" + row + "," + row + "]", "[" + row + "] true", "[" + strings.Replace(row, "/api", "/a/b", 1) + "]", "[]" + strings.Repeat(" ", maxBody)} {
		if _, err := decode(strings.NewReader(raw)); err == nil {
			t.Fatal("accepted invalid response")
		}
	}
	if rows, err := decode(strings.NewReader("[]")); err != nil || rows == nil || len(rows) != 0 {
		t.Fatal("expected empty list")
	}
}

func TestDockerCapacity(t *testing.T) {
	for _, body := range []string{"[]" + strings.Repeat(" ", maxBody), "[" + strings.Repeat("{},", 512) + "{}]"} {
		if _, err := decode(strings.NewReader(body)); err != ErrLimit || EngineDown(err, false) {
			t.Fatal(err)
		}
	}
}

func TestDockerRedirect(t *testing.T) {
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/images/json", 302)
	}))
	if _, err := List(t.Context(), socket); err == nil {
		t.Fatal("accepted redirect")
	}
}

func TestDockerFieldLimits(t *testing.T) {
	for _, v := range []struct {
		key string
		n   int
		ok  bool
	}{
		{strings.Repeat("a", 64), 63, false}, {strings.Repeat("a", 64), 65, false},
		{"api", 255, true}, {"api", 256, false}, {"repo/api:v1", 512, true}, {"repo/api:v1", 513, false},
	} {
		_, err := decode(strings.NewReader("[" + strings.Replace(row, v.key, strings.Repeat("x", v.n), 1) + "]"))
		if (err == nil) != v.ok {
			t.Fatal(v, err)
		}
	}
	if validID(strings.Repeat("a", 63)) || validID(strings.Repeat("a", 65)) {
		t.Fatal("wrong ID length")
	}
}
