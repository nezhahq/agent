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
		reply := c.Handle(t.Context(), socket, q, func() bool { return allow })
		got, _ := json.Marshal(reply)
		if reply.Code != want || strings.Contains(string(got), "PRIVATE") {
			t.Fatal(reply, want)
		}
		return reply.Token
	}
	send(false, "refused")
	q.Expires -= 10
	send(true, "refused")
	q.Expires += 10
	for _, action := range []string{"port", "policy"} {
		q.Action = action
		send(true, "refused")
	}
	q.Action = "delete"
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
