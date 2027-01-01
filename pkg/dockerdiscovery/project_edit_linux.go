package dockerdiscovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const compose = "com.docker.compose."

type projectOperation struct {
	socket, revision, resolved        string
	beforeYAML                        []byte
	conflict                          bool
	file                              *projectFile
	files                             []*projectFile
	names                             []string
	originalReplicas                  replicas
	verifiedReplicas                  replicas
	overrideScale                     int
	replicas                          int
	docker, dir, name, service, paths string
}

// Keep the original project directory and file precedence. Only the selected
// source comes from stdin during validation; deployment always uses disk.
func (p *projectOperation) arguments(input []byte) []string {
	args := []string{"--host", "unix://" + p.socket, "compose", "--project-directory", p.dir, "-p", p.name}
	for _, f := range p.files {
		path := f.path
		if input != nil && f == p.file {
			path = "-"
		}
		args = append(args, "-f", path)
	}
	return args
}

func (p *projectOperation) run(ctx context.Context, input []byte, args ...string) ([]byte, bool) {
	fixed := p.arguments(input)
	cmd := exec.CommandContext(ctx, p.docker, append(fixed, args...)...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/nonexistent", "DOCKER_CONFIG=/nonexistent", "COMPOSE_REMOVE_ORPHANS=0", "COMPOSE_MENU=0", "COMPOSE_PROFILES=", "COMPOSE_BAKE=false", "COMPOSE_EXPERIMENTAL_GIT_REMOTE=false", "COMPOSE_EXPERIMENTAL_OCI_REMOTE=false"}
	cmd.Dir = p.dir
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	if input == nil {
		return nil, cmd.Run() == nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(out, maxBody+1))
	out.Close()
	return data, cmd.Wait() == nil && err == nil && len(data) <= maxBody
}

func (p *projectOperation) hash(ctx context.Context, data []byte) string {
	if p.docker == "" {
		return ""
	}
	out, ok := p.run(ctx, data, "config", "--hash", p.service)
	service, hash, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if !ok || service != p.service || !validID(hash) {
		return ""
	}
	return hash
}

// Let Compose resolve overrides, interpolation and deployment replicas.
// Preserve a CLI-only scale when the merged project specifies no count.
func (p *projectOperation) targetCount(ctx context.Context) int {
	// Validate the full effective service set, including inactive profiles.
	// Applying only one service must not leave another with a stale config hash.
	siblings := func(input []byte) (json.RawMessage, map[string]json.RawMessage) {
		out, ok := p.run(ctx, input, "--profile", "*", "config", "--format", "json")
		var project struct{ Services map[string]json.RawMessage }
		if !ok || json.Unmarshal(out, &project) != nil {
			return nil, nil
		}
		target := project.Services[p.service]
		delete(project.Services, p.service)
		return target, project.Services
	}
	old, before := siblings(p.file.before)
	next, after := siblings(p.file.after)
	var service struct {
		Scale  *int
		Deploy struct{ Replicas *int }
	}
	if old == nil || !maps.EqualFunc(before, after, slices.Equal[json.RawMessage]) || json.Unmarshal(next, &service) != nil {
		return 0
	}
	if count := cmp.Or(service.Scale, service.Deploy.Replicas); count != nil {
		return *count
	}
	p.overrideScale = len(p.originalReplicas)
	return p.overrideScale
}

type replica struct {
	name, state, image string
	number             int
}

type replicas map[string]replica // Engine ID to member, including stopped replicas.

// A replacement can change ID while retaining the same monitored name.
// Only a verified deployment can retire names from the original service.
func (p *projectOperation) summary(reply *DockerReply) {
	reply.Project, reply.Service, reply.Replicas = p.name, p.service, p.replicas
	reply.Compose = true
	after := make(map[string]bool, len(p.verifiedReplicas))
	for _, member := range p.verifiedReplicas {
		after[member.name] = true
	}
	for _, member := range p.originalReplicas {
		reply.Affected = append(reply.Affected, member.name)
		if p.verifiedReplicas != nil && !after[member.name] {
			reply.Removed = append(reply.Removed, member.name)
		}
		delete(after, member.name)
	}
	slices.Sort(reply.Affected)
	slices.Sort(reply.Removed)
	reply.Added = slices.Sorted(maps.Keys(after))
}

// Use the real service members, including stopped replicas. Exclude one-offs.
// Ambiguous projects or duplicate replica numbers may indicate an in-flight
// replacement. Do not edit while the service membership is changing.
func (p *projectOperation) members(e engine, hash string) replicas {
	var rows []struct {
		ID, State, ImageID string
		Names              []string
		Labels             map[string]string
	}
	if !e.call("GET", "/containers/json?all=1", nil, &rows) {
		return nil
	}
	seen := map[int]bool{}
	names := map[string]bool{}
	ids := replicas{}
	for _, r := range rows {
		l := r.Labels
		if l[compose+"project"] != p.name || strings.EqualFold(l[compose+"oneoff"], "true") {
			continue
		}
		if l[compose+"project.config_files"] != p.paths || l[compose+"project.working_dir"] != p.dir {
			return nil
		}
		if l[compose+"service"] != p.service {
			continue
		}
		n := l[compose+"container-number"]
		number, err := strconv.Atoi(n)
		_, duplicate := ids[r.ID]
		if err != nil || number < 1 || seen[number] || duplicate || !validID(r.ID) || l[compose+"config-hash"] != hash || len(r.Names) == 0 || len(ids) >= 512 {
			return nil
		}
		name := strings.TrimPrefix(r.Names[0], "/")
		if len(name) > 255 || !namePattern.MatchString(name) || names[name] {
			return nil
		}
		seen[number], names[name] = true, true
		ids[r.ID] = replica{name, r.State, r.ImageID, number}
	}
	return ids
}

// Revision binds the selector, the whole ordered input set, and all replicas.
// The dashboard can only send an index, never a path or command.
func (x *change) sources() bool {
	paths := strings.SplitN(x.paths, ",", 65)
	if x.File < 0 || x.File >= len(paths) || len(paths) > 64 || !filepath.IsAbs(x.dir) || filepath.Clean(x.dir) != x.dir {
		return false
	}
	if x.dir != filepath.Dir(paths[0]) {
		dir := projectDir(x.dir, true)
		if dir == nil {
			return false
		}
		dir.Close()
	}
	h := sha256.New()
	fmt.Fprint(h, x.File, x.dir, x.originalReplicas)
	for i, path := range paths {
		if slices.Contains(paths[:i], path) {
			return false
		}
		f := openProject(path, i != x.File || x.YAML == "")
		if f == nil || !utf8.Valid(f.before) {
			return false
		}
		if i == x.File {
			x.file = f
		}
		x.files = append(x.files, f)
		x.names = append(x.names, filepath.Base(path))
		io.WriteString(h, f.revision())
	}
	x.revision = fmt.Sprintf("%x", h.Sum(nil))
	return true
}

func (p *projectOperation) intact(applied bool) bool {
	for _, f := range p.files {
		data := f.before
		if f == p.file && applied {
			data = f.after
		}
		if !f.matches(data) {
			return false
		}
	}
	return true
}

func (x *change) project(e engine) bool {
	l := x.info.Config.Labels
	x.name, x.service = l[compose+"project"], l[compose+"service"]
	x.paths, x.dir = l[compose+"project.config_files"], l[compose+"project.working_dir"]
	old := l[compose+"config-hash"]
	x.reason = "compose_labels"
	if len(x.name) > 255 || len(x.service) > 255 || !projectName.MatchString(x.name) || !namePattern.MatchString(x.service) || !strings.EqualFold(l[compose+"oneoff"], "false") || !validID(old) || x.paths == "" || x.dir == "" {
		return false
	}
	x.reason = "compose_mismatch"
	x.originalReplicas = x.members(e, old)
	x.replicas = len(x.originalReplicas)
	if x.originalReplicas[x.ID].name != x.Name || !e.allowed() {
		return false
	}
	x.reason = "compose_path"
	if !x.sources() {
		return false
	}
	if x.Revision != "" && x.revision != x.Revision {
		x.conflict = true
		return false
	}
	for _, bin := range []string{"/usr/bin/docker", "/usr/local/bin/docker"} {
		if _, err := exec.LookPath(bin); err == nil {
			x.docker = bin
			break
		}
	}
	x.beforeYAML = x.file.before
	x.reason = "compose_cli"
	hash := x.hash(e.ctx, x.beforeYAML)
	if hash == "" {
		return false
	}
	x.reason = "compose_mismatch"
	if hash != old {
		return false
	}
	if x.YAML == "" {
		return x.intact(false)
	}
	x.reason = "compose_yaml"
	x.file.after = []byte(x.YAML)
	if bytes.Equal(x.beforeYAML, x.file.after) {
		return false
	}
	x.replicas = x.targetCount(e.ctx)
	if x.replicas < 1 || x.replicas > 512 {
		return false
	}
	x.resolved = x.hash(e.ctx, x.file.after)
	x.after = "running"
	return x.resolved != "" && x.intact(false)
}

func (p *projectOperation) up(e engine, count int) bool {
	if !e.allowed() {
		return false
	}
	args := []string{"up", "-d", "--no-deps", "--no-build", "--pull", "never", "--wait"}
	if count > 0 {
		args = append(args, "--scale", p.service+"="+strconv.Itoa(count))
	}
	_, ok := p.run(e.ctx, nil, append(args, "--", p.service)...)
	// A service without a healthcheck may exit just after Compose returns.
	if ok {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-e.ctx.Done():
			return false
		}
	}
	return ok
}

func (rows replicas) running(count int) bool {
	for _, member := range rows {
		if member.state != "running" {
			return false
		}
	}
	return len(rows) == count
}

// A Compose config hash does not identify the image behind a mutable tag.
func (rows replicas) restored(original replicas) bool {
	if !rows.running(len(original)) {
		return false
	}
	images := make(map[int]string, len(original))
	for _, r := range original {
		images[r.number] = r.image
	}
	for _, r := range rows {
		if r.image == "" || images[r.number] != r.image {
			return false
		}
	}
	return true
}

func (p *projectOperation) install(undo bool, syncDir func(*os.File) error) string {
	if !p.file.swap(undo) {
		return "conflict"
	}
	// Rename has already made the new path visible. Durability is not
	// established until the locked parent directory has been synced.
	if syncDir(p.file.lock) != nil || !p.intact(!undo) {
		return "uncertain"
	}
	return ""
}

func (x *change) deploy(e, recovery engine) string {
	p := &x.projectOperation
	old := x.info.Config.Labels[compose+"config-hash"]
	defer p.file.release()
	if !maps.Equal(p.originalReplicas, p.members(e, old)) || !e.allowed() || !p.intact(false) {
		return "conflict"
	}
	if failure := p.install(false, (*os.File).Sync); failure != "" {
		return failure
	}
	ok := p.up(e, p.overrideScale)
	rows := p.members(e, p.resolved)
	if e.ctx.Err() != nil || !p.intact(true) {
		return "uncertain"
	}
	if ok && rows.running(p.replicas) {
		p.verifiedReplicas = rows
		return "done"
	}

	// Never reapply on an ambiguous engine result or a partially replaced
	// service. If no instance changed, only restore the selected file.
	unchanged := maps.Equal(p.originalReplicas, p.members(recovery, old))
	if (!unchanged && len(rows) != p.replicas) || !recovery.allowed() || p.install(true, (*os.File).Sync) != "" {
		return "uncertain"
	}
	if unchanged {
		return "reverted"
	}
	count := len(p.originalReplicas)
	if p.originalReplicas.running(count) && p.up(recovery, count) && p.members(recovery, old).restored(p.originalReplicas) && p.intact(false) {
		return "reverted"
	}
	return "uncertain"
}
