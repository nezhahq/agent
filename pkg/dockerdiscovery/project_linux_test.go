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
		"old-id": {name: "web-1", state: "running"}, "b": {name: "web-2", state: "running"}, "c": {name: "web-3", state: "exited"},
	}}
	var preview, done DockerReply
	p.summary(&preview)
	if preview.Project != "shop" || preview.Service != "web" || preview.Replicas != 2 ||
		!reflect.DeepEqual(preview.Affected, []string{"web-1", "web-2", "web-3"}) || len(preview.Removed)+len(preview.Added) != 0 {
		t.Fatal(preview)
	}
	p.verifiedReplicas = replicas{"new-id": {name: "web-1", state: "running"}, "d": {name: "web-4", state: "running"}}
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
		{"restart-between", "done"}, {"restart-at-delete", "uncertain"}, {"removed", "done"}, {"kept", "uncertain"}, {"unknown", "uncertain"}, {"rollback-failed", "uncertain"}, {"rollback", "reverted"},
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
			var deletes, runningReads int
			start := "start1"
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
					if isOld && tc.mode == "restart-between" && runningReads < 4 {
						t.Error("deleted backup without two observations of second start and final check")
					}
					if isOld && tc.mode == "restart-at-delete" {
						t.Error("deleted original after a late restart")
					}
					deletes++
					if tc.mode == "restart-between" || tc.mode == "restart-at-delete" {
						return 204, nil
					}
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
					if tc.mode == "restart-at-delete" && nextState == "running" {
						start = "start2"
					}
				} else if state == "running" {
					runningReads++
					if tc.mode == "restart-between" && runningReads == 2 {
						start = "start2"
					}
				}
				return 200, map[string]any{"Id": id, "Image": x.info.Image, "Name": "/" + name, "State": map[string]string{"Status": state, "StartedAt": start}, "HostConfig": hostSettings{NetworkMode: "bridge", ReadonlyRootfs: true, PortBindings: ports(port)}}
			})
			result := x.apply(engine{&http.Client{Transport: h}, t.Context(), func() bool { return true }})
			if tc.mode == "restart-at-delete" && result == "uncertain" && deletes == 0 {
				return
			}
			if result != tc.result || deletes != 1 {
				t.Fatal(result, deletes)
			}
		})
	}
}

func TestComposeRevertedImage(t *testing.T) {
	for _, moved := range []bool{false, true} {
		f := projectFixture(t)
		old, newHash := strings.Repeat("a", 64), strings.Repeat("b", 64)
		x := change{}
		x.info.Config.Labels = map[string]string{compose + "config-hash": old}
		x.resolved = newHash
		p := &x.projectOperation
		p.name, p.service, p.paths, p.dir = "demo", "web", f.path, filepath.Dir(f.path)
		p.file, p.files, p.replicas = f, []*projectFile{f}, 1
		p.docker = filepath.Join(p.dir, "docker")
		if err := os.WriteFile(p.docker, []byte("#!/bin/sh\ngrep -q old compose.yaml\n"), 0700); err != nil {
			t.Fatal(err)
		}
		step := 0
		e := engine{&http.Client{Transport: scriptedEngine(func(r *http.Request) (int, any) {
			step++
			hash, id, img := old, old, old
			if step == 3 || step == 4 {
				hash, id, img = newHash, newHash, newHash
			}
			if step > 4 {
				id = strings.Repeat("c", 64)
				if moved {
					img = newHash
				}
			}
			return 200, []map[string]any{{"ID": id, "ImageID": "sha256:" + img, "Names": []string{"/web"}, "State": "running", "Labels": map[string]string{compose + "project": "demo", compose + "service": "web", compose + "container-number": "1", compose + "config-hash": hash, compose + "project.working_dir": p.dir, compose + "project.config_files": p.paths}}}
		})}, t.Context(), func() bool { return true }}
		p.originalReplicas = p.members(e, old)
		want := "reverted"
		if moved {
			want = "uncertain"
		}
		if got := x.deploy(e, e); got != want || !p.intact(false) {
			t.Errorf("moved=%v got %s", moved, got)
		}
	}
}

func TestComposeScope(t *testing.T) {
	f := projectFixture(t)
	p := projectOperation{dir: filepath.Dir(f.path), file: f, files: []*projectFile{f}, service: "web"}
	p.docker = filepath.Join(p.dir, "docker")
	if err := os.WriteFile(p.docker, []byte("#!/bin/sh\ncat\n"), 0700); err != nil {
		t.Fatal(err)
	}
	f.before = []byte(`{"services":{"web":{"image":"a","scale":1},"worker":{"image":"a"}}}`)
	f.after = []byte(`{"services":{"web":{"image":"b","scale":1},"worker":{"image":"a"}}}`)
	if p.targetCount(t.Context()) != 1 {
		t.Fatal("target-only edit")
	}
	f.after = []byte(`{"services":{"web":{"image":"b","scale":1},"worker":{"image":"b"}}}`)
	if p.targetCount(t.Context()) != 0 {
		t.Fatal("cross-service edit accepted")
	}
}
