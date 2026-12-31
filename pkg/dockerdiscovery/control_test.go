package dockerdiscovery

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlAdmission(t *testing.T) {
	id := strings.Repeat("a", 64)
	var writes atomic.Int32
	var drift, running atomic.Bool
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			writes.Add(1)
			running.Store(r.Method == "POST")
			w.WriteHeader(204)
			return
		}
		name := "/example"
		if drift.Load() {
			name = "/different"
		}
		state := "exited"
		if running.Load() {
			state = "running"
		}
		json.NewEncoder(w).Encode(map[string]any{"Id": id, "Name": name, "State": map[string]string{"Status": state}, "Config": map[string]any{"Env": []string{"PRIVATE"}}})
	}))
	var c Controller
	q := DockerRequest{DockerOperation: DockerOperation{ID: id, Name: "example", Action: "delete"}, Request: strings.Repeat("b", 32), Expires: time.Now().Unix() + 7}
	send := func(allow bool, want string) string {
		raw, _ := json.Marshal(q)
		got := c.Handle(t.Context(), socket, string(raw), func() bool { return allow })
		var reply DockerReply
		if json.Unmarshal([]byte(got), &reply) != nil || reply.Code != want || strings.Contains(got, "PRIVATE") {
			t.Fatal(got, want)
		}
		return reply.Token
	}
	send(false, "refused")
	q.Expires -= 10
	send(true, "refused")
	q.Expires += 10
	q.Token = send(true, "preview")
	q.Confirm = q.Name
	drift.Store(true)
	send(true, "refused")
	drift.Store(false)
	send(true, "conflict")
	q.Token = ""
	q.Confirm = ""
	q.Token = send(true, "preview")
	send(true, "refused")
	q.Token = ""
	q.Token = send(true, "preview")
	q.Confirm = q.Name
	send(true, "done")
	send(true, "conflict")
	q.Action, q.Confirm = "start", ""
	send(true, "refused")
	q.Token = ""
	send(false, "refused")
	send(true, "done")
	send(true, "refused")
	if writes.Load() != 2 {
		t.Fatal("unexpected write count")
	}
}

func TestControlRemap(t *testing.T) {
	var r inspection
	r.Image = "sha256:" + strings.Repeat("f", 64)
	json.Unmarshal([]byte(`{"Networks":{"bridge":{}}}`), &r.NetworkSettings)
	h := &r.HostConfig
	h.NetworkMode = "bridge"
	h.PortBindings = map[string][]binding{"80/tcp": {{"0.0.0.0", "8080"}, {"::", "8080"}}, "443/tcp": {{"", "8443"}}}
	h.Binds = []string{"data:/data:rw", "/host:/app"}
	r.Mounts = []mount{{Type: "volume", Name: "data", Destination: "/data"}, {Type: "bind", Destination: "/app"}}
	next := r.remap("8080", "9080")
	if len(next) != 2 || next["80/tcp"][1] != (binding{"::", "9080"}) || next["443/tcp"][0].HostPort != "8443" || h.PortBindings["80/tcp"][0].HostPort != "8080" {
		t.Fatal("remap lost a binding or changed rollback state")
	}
	h.PortBindings["443/tcp"][0].HostPort = "8080"
	if r.remap("8080", "9080") != nil {
		t.Fatal("ambiguous host port")
	}
}
