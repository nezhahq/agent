package dockerdiscovery

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func projectFixture(t *testing.T) *projectFile {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("mkdir")
	}
	path := filepath.Join(dir, "compose.yaml")
	if os.WriteFile(path, []byte("old"), 0600) != nil {
		t.Fatal("create")
	}
	t.Setenv("NDM_COMPOSE_ROOT", "")
	if openProject(path, false) != nil {
		t.Fatal("empty root must disable editing")
	}
	t.Setenv("NDM_COMPOSE_ROOT", root)
	f := openProject(path, false)
	if f == nil {
		t.Fatal("fixture")
	}
	f.after = []byte("new")
	t.Cleanup(f.release)
	return f
}

func TestProjectDirectorySyncAfterRename(t *testing.T) {
	for _, undo := range []bool{false, true} {
		f := projectFixture(t)
		p := projectOperation{file: f, files: []*projectFile{f}}
		if undo && p.install(false, (*os.File).Sync) != "" {
			t.Fatal("forward rename")
		}
		failed := p.install(undo, func(dir *os.File) error {
			if dir != f.lock || !p.intact(!undo) {
				t.Fatal("sync must follow rename on the locked parent")
			}
			return os.ErrPermission
		})
		if failed != "uncertain" || !p.intact(!undo) {
			t.Fatalf("undo %t, visible but not durable: %s", undo, failed)
		}
	}
}

func TestControlProjectGuards(t *testing.T) {
	for _, kind := range []string{"bytes", "permissions", "oversize", "replace", "hardlink", "symlink", "revoke"} {
		t.Run(kind, func(t *testing.T) {
			f := projectFixture(t)
			if !f.swap(false) {
				t.Fatal("first swap")
			}
			g := openProject(f.path, false)
			if g == nil {
				t.Fatal("cannot read current project")
			}
			g.after = []byte("competing write")
			if g.swap(false) {
				g.release()
				t.Fatal("concurrent swap")
			}
			var err error
			switch kind {
			case "bytes":
				err = os.WriteFile(f.path, []byte("user edits"), 0600)
			case "permissions":
				err = os.Chmod(f.path, 0644)
			case "oversize":
				err = os.WriteFile(f.path, make([]byte, 65537), 0600)
			case "replace", "symlink":
				if err = os.Rename(f.path, f.path+".old"); err != nil {
					t.Fatal(err)
				}
				if kind == "replace" {
					err = os.WriteFile(f.path, f.after, 0600)
				} else {
					err = os.Symlink(f.path+".old", f.path)
				}
			case "hardlink":
				err = os.Link(f.path, f.path+".old")
			case "revoke":
				t.Setenv("NDM_COMPOSE_ROOT", "")
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.matches(f.after) || f.swap(true) {
				t.Fatal("overwrote drift")
			}
		})
	}
}

func TestComposeReadOnlySource(t *testing.T) {
	f := projectFixture(t)
	for _, path := range []string{f.path, filepath.Dir(f.path)} {
		st, err := os.Stat(path)
		if err != nil || os.Chmod(path, st.Mode()&^0200) != nil {
			t.Fatal("read-only fixture")
		}
		source := openProject(f.path, true)
		if source == nil || openProject(f.path, false) != nil {
			t.Fatal("read-only access")
		}
		source.after = f.after
		if source.swap(false) {
			t.Fatal("read-only replacement")
		}
		if err := os.Chmod(path, st.Mode()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestComposeAdmission(t *testing.T) {
	f := projectFixture(t)
	id := strings.Repeat("a", 64)
	labels := map[string]string{compose + "project": "demo", compose + "service": "db", compose + "project.working_dir": filepath.Dir(f.path), compose + "project.config_files": f.path, compose + "container-number": "1", compose + "config-hash": strings.Repeat("b", 64), compose + "oneoff": "False"}
	info := inspection{ID: id, Name: "/demo-db-1"}
	info.State.Status = "running"
	info.HostConfig.NetworkMode = "host"
	info.HostConfig.Binds = []string{"/app:/data"}
	info.Config.Labels = labels
	rows := []map[string]any{{"Id": id, "Names": []string{"/demo-db-1"}, "Labels": labels}}
	e := engine{&http.Client{Transport: scriptedEngine(func(r *http.Request) (int, any) {
		if r.Method == "GET" {
			switch r.URL.Path {
			case "/containers/" + id + "/json":
				return 200, info
			case "/containers/json":
				return 200, rows
			}
		}
		t.Fatal("unexpected engine request")
		return 500, nil
	})}, t.Context(), func() bool { return true }}
	op := DockerOperation{ID: id, Name: "demo-db-1", Action: "compose", YAML: "test"}
	original := change{DockerOperation: op}
	original.paths, original.dir = f.path, filepath.Dir(f.path)
	original.originalReplicas = replicas{id: {name: "demo-db-1"}}
	if !original.sources() {
		t.Fatal("missing original revision")
	}
	op.Revision = original.revision
	reject := func(reason string) {
		t.Helper()
		x := change{DockerOperation: op}
		if x.prepare(e) || x.reason != reason {
			t.Fatal("unexpected admission", x.reason)
		}
	}
	if err := os.Rename(f.path, f.path+".prev"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path, f.before, 0600); err != nil {
		t.Fatal(err)
	}
	x := change{DockerOperation: op}
	if x.prepare(e) || !x.conflict {
		t.Fatal("same content replacement")
	}
	rows = append(rows, rows[0])
	reject("compose_mismatch")
	rows = rows[:1]
	sibling := maps.Clone(labels)
	sibling[compose+"container-number"] = "2"
	rows = append(rows, map[string]any{"Id": strings.Repeat("b", 64), "Names": []string{"/demo-db-2"}, "Labels": sibling, "State": "exited"})
	p := projectOperation{name: "demo", service: "db", dir: filepath.Dir(f.path), paths: f.path}
	if list := p.members(e, labels[compose+"config-hash"]); len(list) != 2 || list[strings.Repeat("b", 64)].state != "exited" {
		t.Fatal("stopped replica missing")
	}
	rows = rows[:1]
	for _, root := range []string{"/", "", "relative", filepath.Dir(f.path) + "2"} {
		t.Setenv("NDM_COMPOSE_ROOT", root)
		reject("compose_path")
	}
	if os.Unsetenv("NDM_COMPOSE_ROOT") != nil || openProject(f.path, false) == nil {
		t.Fatal("unset root must allow a local project")
	}
	labels[compose+"project.config_files"] += ",override.yml"
	reject("compose_path")
	delete(labels, compose+"project.config_files")
	reject("compose_labels")
	op = DockerOperation{ID: id, Name: op.Name, Action: "run"}
	reject("")
	op.Action = "stop"
	x = change{DockerOperation: op}
	if !x.prepare(e) || !x.compose || x.file != nil {
		t.Fatal("lifecycle must only require Engine")
	}
}

func TestComposeVerifiedMembers(t *testing.T) {
	p := projectOperation{name: "shop", service: "web", replicas: 2, originalReplicas: replicas{
		"old-id": {"web-1", "running"}, "b": {"web-2", "running"}, "c": {"web-3", "exited"},
	}}
	var preview, done DockerReply
	p.summary(&preview)
	if preview.Project != "shop" || preview.Service != "web" || preview.Replicas != 2 ||
		!reflect.DeepEqual(preview.Affected, []string{"web-1", "web-2", "web-3"}) || len(preview.Removed)+len(preview.Added) != 0 {
		t.Fatal(preview)
	}
	p.verifiedReplicas = replicas{"new-id": {"web-1", "running"}, "d": {"web-4", "running"}}
	p.summary(&done)
	if !reflect.DeepEqual(done.Affected, preview.Affected) || !reflect.DeepEqual(done.Removed, []string{"web-2", "web-3"}) || !reflect.DeepEqual(done.Added, []string{"web-4"}) {
		t.Fatal(done)
	}
}

func TestComposeFiles(t *testing.T) {
	first := projectFixture(t)
	dir := filepath.Dir(first.path)
	second := filepath.Join(dir, "override file.yml")
	if err := os.WriteFile(second, []byte("override"), 0644); err != nil {
		t.Fatal(err)
	}
	source := func(index int) *change {
		x := &change{DockerOperation: DockerOperation{File: index}}
		x.dir, x.paths = filepath.Dir(dir), first.path+","+second
		if !x.sources() {
			t.Fatal("file set")
		}
		return x
	}
	x := source(1)
	want := []string{"-f", first.path, "-f", "-"}
	args := x.arguments([]byte("override"))
	if !reflect.DeepEqual(args[len(args)-4:], want) || x.file.path != second || x.revision == source(0).revision {
		t.Fatal("selector or precedence")
	}
	args = x.arguments(nil)
	if args[len(args)-1] != second {
		t.Fatal("apply must use installed files")
	}
	if err := os.WriteFile(first.path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if x.intact(false) || source(1).revision == x.revision {
		t.Fatal("sibling conflict")
	}
}

func TestControlDeleteReconciliation(t *testing.T) {
	for _, tc := range []struct{ mode, result string }{
		{"removed", "done"}, {"kept", "uncertain"}, {"unknown", "uncertain"}, {"rollback-failed", "uncertain"}, {"rollback", "reverted"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
			ports := func(port string) map[string][]binding {
				return map[string][]binding{"80/tcp": {{"127.0.0.1", port}, {"::1", port}}}
			}
			x := change{
				DockerOperation: DockerOperation{ID: old, Name: "web", Action: "run"},
				run:             &runSpec{Name: "web", Network: "bridge", Ports: ports("8081")},
				raw:             map[string]json.RawMessage{"Config": json.RawMessage("{}"), "HostConfig": json.RawMessage("{}")},
			}
			x.info.Image = "sha256:" + strings.Repeat("c", 64)
			x.run.imageID = x.info.Image
			x.info.State.Status = "running"
			x.info.HostConfig.NetworkMode = "bridge"
			x.info.HostConfig.ReadonlyRootfs = true
			x.info.HostConfig.PortBindings = ports("8080")
			oldName, oldState, nextState := "web", "running", "created"
			var deletes int
			h := scriptedEngine(func(r *http.Request) (int, any) {
				isOld := strings.Contains(r.URL.Path, old)
				action := filepath.Base(r.URL.Path)
				switch r.Method {
				case "POST":
					switch action {
					case "stop":
						if isOld {
							oldState = "exited"
						} else {
							nextState = "exited"
						}
					case "rename":
						oldName = r.URL.Query().Get("name")
					case "create":
						var body inspection
						if json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body.HostConfig.PortBindings, ports("8081")) {
							t.Fatal("replacement lost a port binding")
						}
						return 201, map[string]string{"Id": next}
					case "start":
						if isOld {
							oldState = "running"
						} else {
							nextState = "running"
							if strings.HasPrefix(tc.mode, "rollback") {
								return 500, nil
							}
						}
					default:
						t.Fatalf("unexpected %s", action)
					}
					return 204, nil
				case "DELETE":
					if r.URL.Query().Get("v") != "0" || r.URL.Query().Get("force") != "0" {
						t.Fatal("unsafe removal")
					}
					deletes++
					if !isOld && tc.mode == "rollback" {
						return 204, nil
					}
					return 0, nil
				}
				id, name, state, port := next, "web", nextState, "8081"
				if isOld {
					if deletes > 0 && tc.mode == "removed" {
						return 404, nil
					}
					if deletes > 0 && tc.mode == "unknown" {
						return 0, nil
					}
					id, name, state, port = old, oldName, oldState, "8080"
				}
				return 200, map[string]any{"Id": id, "Image": x.info.Image, "Name": "/" + name, "State": map[string]string{"Status": state}, "HostConfig": hostSettings{NetworkMode: "bridge", ReadonlyRootfs: true, PortBindings: ports(port)}}
			})
			result := x.apply(engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }})
			if result != tc.result || deletes != 1 {
				t.Fatal(result, deletes)
			}
		})
	}
}
