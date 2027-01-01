package dockerdiscovery

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunProjection(t *testing.T) {
	x := change{DockerOperation: DockerOperation{Name: "cache"}}
	x.info.Config.Image = "demo:1"
	x.info.Config.Env = []string{"TOKEN=demo", "MODE=a=b"}
	x.info.Config.Labels = map[string]string{"other": "hidden"}
	x.info.HostConfig.RestartPolicy = policy{Name: "no"}
	x.info.HostConfig.NetworkMode = "bridge"
	if !x.prepareRun(engine{}) || strings.Contains(string(x.beforeYAML), "hidden") {
		t.Fatal("unexpected projection")
	}
	var spec runSpec
	if json.Unmarshal(x.beforeYAML, &spec) != nil || spec.Env[0] != "TOKEN=demo" {
		t.Fatal("source")
	}
	spec.Restart = "always"
	spec.Env[0], spec.Env[1] = spec.Env[1], spec.Env[0]
	spec.Binds = []string{}
	spec.Ports = map[string][]binding{}
	b, _ := json.Marshal(spec)
	x.YAML = string(b)
	x.Revision = x.revision
	if !x.prepareRun(engine{}) || x.run != nil || x.after != "always" {
		t.Fatal("expected in-place update")
	}
	x.YAML = `{"restart":"always"}`
	if x.prepareRun(engine{}) {
		t.Fatal("accepted incomplete spec")
	}
	x.YAML = string(b)
	x.info.Config.Image = "demo:2"
	x.raw = map[string]json.RawMessage{"Config": json.RawMessage(`{"Image":"demo:2"}`)}
	if x.prepareRun(engine{}) || !x.conflict {
		t.Fatal("stale revision")
	}
}

func TestRunImageDefaults(t *testing.T) {
	var original inspection
	defaults := []string{"MODE=default"}
	volumes := map[string]struct{}{"/data": {}}
	s := runSpec{Name: "web", Env: []string{"MODE=custom", "X=a=b"}, Binds: []string{"store:/data:ro"}}
	if !s.bindDefaults(original, defaults, volumes) {
		t.Fatal("explicit override")
	}
	created := inspection{Name: "/web", Mounts: []mount{{Type: "volume", Name: "store", Destination: "/data"}}}
	created.Config.Env = []string{"X=a=b", "MODE=custom"}
	created.HostConfig.Binds = s.Binds
	if !s.matches(created) {
		t.Fatal("same settings")
	}
	for _, m := range []mount{
		{Type: "volume", Name: "other", Destination: "/data"},
		{Type: "volume", Name: "store", Destination: "/other"},
		{Type: "volume", Name: "store", Destination: "/data", RW: true},
	} {
		created.Mounts[0] = m
		if s.matches(created) {
			t.Fatal("different mount accepted", m)
		}
	}
	s.Env = nil
	if s.bindDefaults(original, defaults, volumes) {
		t.Fatal("would restore default environment")
	}
	s.Binds = nil
	if s.bindDefaults(original, nil, volumes) {
		t.Fatal("would create anonymous volume")
	}
}

func TestRunReplacement(t *testing.T) {
	for _, initial := range []string{"running", "exited"} {
		for _, drift := range []string{"volume", "environment", "late", "none"} {
			t.Run(initial+"/"+drift, func(t *testing.T) {
				old := inspection{ID: strings.Repeat("a", 64), Name: "/web", Image: "sha256:" + strings.Repeat("c", 64)}
				old.State.Status = initial
				old.Config.Image = "demo:1"
				old.HostConfig.NetworkMode = "bridge"
				old.HostConfig.RestartPolicy.Name = "no"
				old.HostConfig.Binds = []string{"store:/data:ro"}
				old.Mounts = []mount{{Type: "volume", Name: "store", Destination: "/data"}}
				json.Unmarshal([]byte(`{"Networks":{"bridge":{}}}`), &old.NetworkSettings)
				next := old
				next.ID, next.Name, next.State.Status = strings.Repeat("b", 64), "/api", "created"
				next.State.StartedAt = "2026-12-30T00:00:00Z"
				next.HostConfig.Binds, next.Mounts = nil, nil
				switch drift {
				case "volume":
					next.Mounts = []mount{{Type: "volume", Name: "anonymous", Destination: "/data"}}
				case "environment":
					next.Config.Env = []string{"MODE=restored"}
				}
				var mu sync.Mutex
				var removed, started, inspected bool
				socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					enc := json.NewEncoder(w)
					row := &old
					if strings.Contains(r.URL.Path, next.ID) {
						row = &next
					}
					switch {
					case strings.HasPrefix(r.URL.Path, "/images/"):
						enc.Encode(map[string]string{"Id": old.Image})
					case r.Method == "GET":
						if row == &next {
							if drift == "late" && inspected {
								next.Config.Env = []string{"MODE=restored"}
							}
							inspected = true
						}
						enc.Encode(row)
					case r.Method == "DELETE":
						removed = removed || row == &old
					case strings.HasSuffix(r.URL.Path, "/stop"):
						row.State.Status = "exited"
					case strings.HasSuffix(r.URL.Path, "/rename"):
						row.Name = "/" + r.URL.Query().Get("name")
					case strings.HasSuffix(r.URL.Path, "/create"):
						enc.Encode(map[string]string{"Id": next.ID})
					case strings.HasSuffix(r.URL.Path, "/start"):
						row.State.Status = "running"
						started = started || row == &next
					default:
						t.Error("unexpected operation")
					}
				}))
				var c Controller
				q := DockerRequest{DockerOperation: DockerOperation{ID: old.ID, Name: "web", Action: "run"}, Request: strings.Repeat("d", 32), Expires: time.Now().Unix() + 10}
				send := func() DockerReply { return c.Handle(t.Context(), socket, q, func() bool { return true }) }
				source := send()
				q.Revision = source.Revision
				q.YAML = strings.Replace(strings.Replace(source.YAML, `"web"`, `"api"`, 1), `["store:/data:ro"]`, "[]", 1)
				preview := send()
				rename := func(r DockerReply) bool {
					return len(r.Removed) == 1 && r.Removed[0] == "web" && len(r.Added) == 1 && r.Added[0] == "api"
				}
				if preview.Code != "preview" || preview.After != "rebuild" || !rename(preview) {
					t.Fatal("expected last mount removal and rename", preview)
				}
				q.Token = preview.Token
				result := send()
				mu.Lock()
				defer mu.Unlock()
				if drift == "late" {
					if result.Code != "uncertain" || removed || rename(result) {
						t.Fatal("deleted original after late mismatch", result)
					}
				} else if drift == "none" {
					if result.Code != "done" || !removed || !rename(result) || started != (initial == "running") {
						t.Fatal(result)
					}
				} else if result.Code != "reverted" || removed || started || old.Name != "/web" || old.State.Status != initial || rename(result) {
					t.Fatal("did not preserve original", result)
				}
			})
		}
	}
}

func TestRunMountOrder(t *testing.T) {
	id := strings.Repeat("a", 64)
	var mu sync.Mutex
	a, b := map[string]any{"Name": "data", "Destination": "/data", "RW": true, "Mode": "z"}, map[string]any{"Name": "logs", "Destination": "/logs"}
	rows := []any{a, b}
	restart := "no"
	socket := startSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "POST" {
			restart = "always"
			w.Write([]byte("{}"))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Id": id, "Name": "/web", "Config": map[string]string{"Image": "web:v1"}, "HostConfig": hostSettings{RestartPolicy: policy{Name: restart}}, "Mounts": rows, "State": map[string]string{"Status": "exited"}})
	}))
	var c Controller
	q := DockerRequest{DockerOperation: DockerOperation{ID: id, Name: "web", Action: "run"}, Request: strings.Repeat("d", 32), Expires: time.Now().Unix() + 10}
	send := func(want string) DockerReply {
		r := c.Handle(t.Context(), socket, q, func() bool { return true })
		if r.Code != want {
			t.Fatalf("wanted %s got %s", want, r.Code)
		}
		return r
	}
	src := send("source")
	q.YAML = strings.Replace(src.YAML, `"no"`, `"always"`, 1)
	q.Revision = src.Revision
	for k, v := range map[string]any{"Name": "other", "Destination": "/other", "RW": false, "Mode": "Z"} {
		mu.Lock()
		old := a[k]
		a[k] = v
		mu.Unlock()
		send("conflict")
		mu.Lock()
		a[k] = old
		mu.Unlock()
	}
	mu.Lock()
	rows[0], rows[1] = rows[1], rows[0]
	mu.Unlock()
	q.Token = send("preview").Token
	mu.Lock()
	rows[0], rows[1] = rows[1], rows[0]
	mu.Unlock()
	send("done")
}

func TestRunSwitchDefaults(t *testing.T) {
	oldID, newID := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	for _, field := range []string{"Cmd", "Entrypoint", "WorkingDir", "Healthcheck"} {
		t.Run(field, func(t *testing.T) {
			values := func(s string) any {
				switch field {
				case "WorkingDir":
					return "/" + s
				case "Healthcheck":
					return map[string]any{"Test": []string{"CMD", s}}
				default:
					return []string{s}
				}
			}
			source := map[string]any{field: values("old")}
			h := scriptedEngine(func(r *http.Request) (int, any) {
				if strings.Contains(r.URL.Path, oldID) {
					return 200, map[string]any{"Id": oldID, "Config": source}
				}
				return 200, map[string]any{"Id": newID, "Config": map[string]any{field: values("new")}}
			})
			e := engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }}
			for _, v := range []string{"old", "override"} {
				x := change{DockerOperation: DockerOperation{Name: "web"}}
				x.info.Image, x.info.Config.Image = oldID, "web:v1"
				x.info.HostConfig.RestartPolicy.Name = "no"
				x.info.HostConfig.NetworkMode = "bridge"
				json.Unmarshal([]byte(`{"Networks":{"bridge":{}}}`), &x.info.NetworkSettings)
				raw, _ := json.Marshal(map[string]any{field: values(v)})
				json.Unmarshal(raw, &x.info.Config)
				x.raw = map[string]json.RawMessage{"Config": raw}
				if !x.prepareRun(e) {
					t.Fatal("source")
				}
				x.Revision = x.revision
				x.YAML = strings.Replace(string(x.beforeYAML), "web:v1", "web:v2", 1)
				if x.prepareRun(e) != (v == "override") {
					t.Errorf("unexpected admission for %s", v)
				}
			}
		})
	}
}
