package dockerdiscovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const MaxControl = 400 << 10
const maxEditBytes = 64 << 10

type DockerOperation struct {
	File     int    `json:"file,omitempty"`
	YAML     string `json:"yaml,omitempty"`
	Revision string `json:"revision,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Action   string `json:"action"`
	Token    string `json:"token,omitempty"`
	Confirm  string `json:"confirm,omitempty"`
}
type DockerRequest struct {
	DockerOperation
	Request string
	Expires int64
}
type DockerReply struct {
	Project  string   `json:"project,omitempty"`
	Affected []string `json:"affected,omitempty"`
	Removed  []string `json:"removed,omitempty"`
	Added    []string `json:"added,omitempty"`
	WorkDir  string   `json:"work_dir,omitempty"`
	Service  string   `json:"service,omitempty"`
	Files    []string `json:"files,omitempty"`
	Replicas int      `json:"replicas,omitempty"`
	YAML     string   `json:"yaml,omitempty"`
	Revision string   `json:"revision,omitempty"`
	Request  string   `json:"request,omitempty"`
	Code     string   `json:"code"`
	Token    string   `json:"token,omitempty"`
	Before   string   `json:"before,omitempty"`
	After    string   `json:"after,omitempty"`
	Compose  bool     `json:"compose,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// The sole pending preview is scoped to a task stream. A different preview
// invalidates it. A process-wide lock also excludes a reconnect during rollback.
type Controller struct{ plan *proposal }
type proposal struct {
	token  string
	until  time.Time
	digest [32]byte
}

var mutation sync.Mutex

type binding struct{ HostIp, HostPort string }
type policy struct {
	Name              string
	MaximumRetryCount int
}
type hostSettings struct {
	AutoRemove, Privileged, ReadonlyRootfs, PublishAllPorts bool
	NetworkMode, PidMode, IpcMode, UTSMode, Runtime         string
	PortBindings                                            map[string][]binding
	RestartPolicy                                           policy
	Binds, CapAdd, VolumesFrom, Links, SecurityOpt          []string
	Devices, DeviceRequests                                 []json.RawMessage
	Mounts                                                  []struct {
		Source, Target, Type string
		ReadOnly             bool
	}
}
type mount struct {
	Type, Source, Destination, Name string
	RW                              bool
}
type inspection struct {
	ID, Name, Image, Created string
	State                    struct {
		Status, StartedAt, FinishedAt string
		Health                        *struct{ Status string }
	}
	Config struct {
		launchSettings
		Env     []string
		Image   string
		Labels  map[string]string
		Volumes map[string]struct{}
	}
	HostConfig      hostSettings
	Mounts          []mount
	NetworkSettings struct {
		Networks map[string]struct {
			IPAMConfig json.RawMessage
			Aliases    []string
			Links      []string
		}
	}
}
type change struct {
	DockerOperation
	info          inspection
	raw           map[string]json.RawMessage
	before, after string
	compose       bool
	reason        string
	projectOperation
	run *runSpec
}

type engine struct {
	client  *http.Client
	ctx     context.Context
	allowed func() bool
}

func (e engine) call(method, path string, body any, out any) bool {
	status := e.request(method, path, body, out)
	return status >= 200 && status < 300
}

func (e engine) request(method, path string, body any, out any) int {
	if e.ctx.Err() != nil || method != "GET" && !e.allowed() {
		return 0
	}
	var buf bytes.Buffer
	if body != nil && json.NewEncoder(&buf).Encode(body) != nil {
		return 0
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://docker"+path, &buf)
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := e.client.Do(req)
	if err != nil {
		return 0
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 || out == nil {
		return r.StatusCode
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(b) > maxBody || json.Unmarshal(b, out) != nil {
		return 0
	}
	return r.StatusCode
}
func (e engine) inspect(id string) (inspection, bool) {
	var r inspection
	ok := validID(id) && e.call("GET", "/containers/"+id+"/json", nil, &r) && r.ID == id
	return r, ok
}

func (c *Controller) Handle(ctx context.Context, socket string, in DockerRequest, allowed func() bool) DockerReply {
	reply := DockerReply{Code: "refused"}
	now := time.Now()
	if len(in.Request) != 32 || !utf8.ValidString(in.YAML) {
		return reply
	}
	reply.Request = in.Request
	if !mutation.TryLock() {
		reply.Code = "conflict"
		return reply
	}
	defer mutation.Unlock()
	if !filepath.IsAbs(socket) || !allowed() || ctx.Err() != nil || !inWindow(in.Expires, now) || !validID(in.ID) || len(in.Name) > 255 || !namePattern.MatchString(in.Name) {
		c.plan = nil
		return reply
	}
	plan := c.plan
	c.plan = nil
	token := in.Token
	direct := in.Action == "start" || in.Action == "stop" || in.Action == "restart"
	if direct && (token != "" || in.Confirm != "") {
		return reply
	}
	edit := in.Action == "compose" || in.Action == "run"
	if edit {
		if in.Action == "run" && in.File != 0 || in.File < 0 || in.File >= 64 || len(in.YAML) > maxEditBytes ||
			(in.YAML != "" || in.Revision != "" || token != "") && (!validID(in.Revision) || in.YAML == "") {
			return reply
		}
	} else if in.File != 0 || in.Revision != "" || in.YAML != "" || token != "" && in.Action == "delete" && in.Confirm != in.Name {
		return reply
	}
	if token != "" && (plan == nil || plan.token != token || !now.Before(plan.until)) {
		reply.Code = "conflict"
		return reply
	}
	client := localClient(socket)
	client.Timeout = 7 * time.Second
	e := engine{client, ctx, allowed}
	x := change{DockerOperation: in.DockerOperation}
	if in.Action == "compose" {
		prepareCtx, cancel := context.WithDeadline(ctx, time.Unix(in.Expires, 0))
		defer cancel()
		e.ctx = prepareCtx
		x.socket = socket
	}
	if !x.prepare(e) {
		if x.conflict {
			reply.Code = "conflict"
		} else if token == "" && x.compose {
			reply.Reason = x.reason
			if reply.Reason == "" {
				reply.Reason = "compose_unsafe"
			}
		}
		return reply
	}
	if !allowed() || e.ctx.Err() != nil {
		return reply
	}
	if edit && in.YAML == "" {
		reply.Code, reply.YAML, reply.Revision = "source", string(x.beforeYAML), x.revision
		if x.compose {
			reply.WorkDir, reply.Service = x.dir, x.service
			reply.Files, reply.Replicas, reply.Compose = x.names, x.replicas, true
		}
		return reply
	}
	if !direct {
		// Bind the operation and inspected state without retaining source text.
		in.Token, in.Confirm = "", ""
		spec, _ := json.Marshal([]any{in.DockerOperation, x.info.State, x.info.Image, x.info.Created, x.info.NetworkSettings,
			x.raw["Config"], x.raw["HostConfig"], x.raw["Mounts"], x.resolved, x.replicas})
		digest := sha256.Sum256(spec)
		if token == "" {
			var b [16]byte
			rand.Read(b[:])
			reply.Token = hex.EncodeToString(b[:])
			c.plan = &proposal{token: reply.Token, until: time.Now().Add(30 * time.Second), digest: digest}
			x.describeChange(&reply)
			reply.Code, reply.Before, reply.After, reply.Compose = "preview", x.before, x.after, x.compose
			return reply
		}
		if plan.digest != digest || !time.Now().Before(plan.until) {
			reply.Code = "conflict"
			return reply
		}
	}
	if ctx.Err() != nil || !inWindow(in.Expires, time.Now()) {
		reply.Code = "conflict"
		return reply
	}
	// A lost stream must not cancel verification or recovery after admission.
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 36*time.Second)
	defer cancel()
	e.ctx = work
	reply.Code = x.apply(e)
	if reply.Code == "done" {
		x.describeChange(&reply)
	}
	return reply
}

func (x *change) describeChange(reply *DockerReply) {
	if x.Action == "compose" {
		x.summary(reply)
	} else if x.run != nil && x.Name != x.run.Name {
		reply.Removed, reply.Added = []string{x.Name}, []string{x.run.Name}
	}
}

func inWindow(expires int64, now time.Time) bool {
	return expires > now.Unix() && expires <= now.Unix()+12
}
func (x *change) prepare(e engine) bool {
	var data json.RawMessage
	var r inspection
	if !validID(x.ID) || !e.call("GET", "/containers/"+x.ID+"/json", nil, &data) ||
		json.Unmarshal(data, &r) != nil || r.ID != x.ID || r.Name != "/"+x.Name {
		return false
	}
	for k := range r.Config.Labels {
		if strings.HasPrefix(k, "com.docker.swarm.") || strings.HasPrefix(k, "io.kubernetes.") {
			return false
		}
		x.compose = x.compose || strings.HasPrefix(k, "com.docker.compose.")
	}
	x.info, x.before = r, r.State.Status
	h := r.HostConfig
	running := x.before == "running"
	if x.Action != "compose" && !running && x.before != "exited" && x.before != "created" {
		return false
	}
	switch x.Action {
	case "start":
		return !running
	case "stop", "restart":
		return running && !h.AutoRemove
	}
	if json.Unmarshal(data, &x.raw) != nil {
		return false
	}
	// Inspect can reorder mounts. Canonicalize once for both revision and
	// confirmation, preserving all attributes, including unknown fields.
	if len(r.Mounts) > 1 {
		var mounts []map[string]json.RawMessage
		if json.Unmarshal(x.raw["Mounts"], &mounts) != nil {
			return false
		}
		slices.SortFunc(mounts, func(a, b map[string]json.RawMessage) int { return bytes.Compare(a["Destination"], b["Destination"]) })
		x.raw["Mounts"], _ = json.Marshal(mounts)
	}
	if x.Action == "compose" {
		return x.compose && x.project(e)
	}
	if x.before == "created" {
		return false
	}
	if x.Action == "delete" {
		x.after = "removed"
		return !running
	}
	if x.Action != "run" || x.compose || running && r.State.Health != nil && r.State.Health.Status != "healthy" {
		return false
	}
	return x.prepareRun(e)
}

// Recreating a standalone container needs more information than lifecycle
// actions. Replay the original HostConfig only for reproducible bindings.
func (r inspection) replayable() bool {
	h := r.HostConfig
	if h.AutoRemove || h.Privileged || h.PublishAllPorts || h.PidMode != "" || h.UTSMode != "" || h.IpcMode == "host" || strings.HasPrefix(h.IpcMode, "container:") ||
		len(h.CapAdd)+len(h.Devices)+len(h.DeviceRequests)+len(h.VolumesFrom)+len(h.Links)+len(h.SecurityOpt) > 0 ||
		h.Runtime != "" && h.Runtime != "runc" || !strings.HasPrefix(r.Image, "sha256:") || !validID(r.Image[7:]) {
		return false
	}
	mode := h.NetworkMode
	if mode == "default" {
		mode = "bridge"
	}
	net, ok := r.NetworkSettings.Networks[mode]
	if !ok || len(r.NetworkSettings.Networks) != 1 || !slices.Contains([]string{"bridge", "host", "none"}, mode) ||
		len(net.Aliases)+len(net.Links) > 0 || len(net.IPAMConfig) > 0 && string(net.IPAMConfig) != "null" {
		return false
	}
	// Implicit (anonymous) volumes would acquire a new identity on create.
	for _, m := range r.Mounts {
		if m.Type == "bind" {
			continue
		}
		pair := m.Name + ":" + m.Destination
		named := slices.ContainsFunc(h.Binds, func(v string) bool { return v == pair || strings.HasPrefix(v, pair+":") })
		for _, spec := range h.Mounts {
			named = named || spec.Type == "volume" && spec.Target == m.Destination && spec.Source == m.Name
		}
		if m.Type != "volume" || m.Name == "" || !named {
			return false
		}
	}
	return true
}
func (e engine) action(id, action string) bool {
	return validID(id) && e.call("POST", "/containers/"+id+"/"+action, nil, nil)
}

type verification uint8

const (
	pending verification = iota
	verified
	failed
)

func healthy(r inspection) bool {
	return r.State.Status == "running" && (r.State.Health == nil || r.State.Health.Status == "healthy")
}

// "starting" and transport loss are not failed health checks. Never tear
// down a replacement just because the verification budget ran out.
func (e engine) verify(id, name string, live bool, want *policy) verification {
	result, _ := e.verifyStart(id, name, live, want)
	return result
}

func (e engine) verifyStart(id, name string, live bool, want *policy) (verification, string) {
	ctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
	defer cancel()
	e.ctx = ctx
	var started string
	stable := false
	for ctx.Err() == nil {
		r, ok := e.inspect(id)
		if !ok || r.Name != "/"+name || want != nil && r.HostConfig.RestartPolicy != *want {
			return pending, ""
		}
		switch {
		case !live:
			if r.State.Status == "exited" {
				return verified, ""
			}
			if want != nil || r.State.Status != "running" {
				return pending, ""
			}
		case healthy(r):
			if stable && r.State.StartedAt == started {
				return verified, started
			}
			started, stable = r.State.StartedAt, true
		case r.State.Status == "exited" || r.State.Status == "running" && r.State.Health != nil && r.State.Health.Status == "unhealthy":
			return failed, ""
		default:
			stable = false
		}
		select {
		case <-ctx.Done():
			return pending, ""
		case <-time.After(250 * time.Millisecond):
		}
	}
	return pending, ""
}

// Docker can keep stopping after the HTTP request times out. Only read
// back the admitted ID. Never repeat the stop, force a kill or assume exit.
func (e engine) stop(id, name string) bool {
	if !e.allowed() {
		return false
	}
	e.action(id, "stop?t=-1")
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	e.ctx = ctx
	return e.verify(id, name, false, nil) == verified
}

func (e engine) remove(id, name string) bool {
	return e.removeIf(id, name, nil)
}
func (e engine) removeIf(id, name string, check func() bool) bool {
	r, ok := e.inspect(id)
	if !ok || r.Name != "/"+name || r.State.Status != "exited" && r.State.Status != "created" {
		return false
	}
	if check != nil && !check() {
		return false
	}
	if e.call("DELETE", "/containers/"+id+"?force=0&v=0", nil, nil) {
		return true
	}
	// Lost acknowledgement. Only a definite absence resolves it.
	return e.request("GET", "/containers/"+id+"/json", nil, nil) == http.StatusNotFound
}
func (e engine) update(id string, value policy) int {
	var response struct{ Warnings []string }
	status := e.request("POST", "/containers/"+id+"/update", map[string]policy{"RestartPolicy": value}, &response)
	if len(response.Warnings) > 0 {
		return 0
	}
	return status
}

func (x *change) apply(e engine) string {
	if !e.allowed() || e.ctx.Err() != nil {
		return "refused"
	}
	// Leave at least twelve seconds of the admitted work window for recovery.
	recovery := e
	forward, cancel := context.WithTimeout(e.ctx, 24*time.Second)
	defer cancel()
	e.ctx = forward
	id := x.ID
	running := x.info.State.Status == "running"
	switch x.Action {
	case "compose":
		return x.deploy(e, recovery)
	case "run":
		if x.run == nil {
			return x.update(e, recovery, running)
		}
		return x.replace(e, recovery)
	case "delete":
		if e.remove(id, x.Name) {
			return "done"
		}
	case "stop":
		if e.stop(id, x.Name) {
			return "done"
		}
	case "restart", "start":
		action := x.Action
		if running {
			action = "restart?t=-1"
		}
		if !e.action(id, action) {
			return "uncertain"
		}
		switch e.verify(id, x.Name, true, nil) {
		case verified:
			return "done"
		case failed:
			// stop verifies "exited". A first start cannot restore "created".
			if !running && recovery.stop(id, x.Name) && x.info.State.Status == "exited" {
				return "reverted"
			}
		}
	default:
		return "refused"
	}
	return "uncertain"
}

func (x *change) update(e, recovery engine, running bool) string {
	original, updated := x.info.HostConfig.RestartPolicy, policy{Name: x.after}
	// A matching inspect does not identify the writer. Never undo someone
	// else's update after a rejection or a lost acknowledgement.
	status := e.update(x.ID, updated)
	if status == http.StatusConflict {
		return "conflict"
	}
	if status != http.StatusOK {
		return "uncertain"
	}
	switch e.verify(x.ID, x.Name, running, &updated) {
	case verified:
		return "done"
	case pending:
		return "uncertain"
	}
	r, ok := recovery.inspect(x.ID)
	if !ok || r.Name != "/"+x.Name || r.State.Status != x.info.State.Status {
		return "uncertain"
	}
	if r.HostConfig.RestartPolicy == updated {
		if recovery.update(x.ID, original) != http.StatusOK {
			return "uncertain"
		}
	} else if r.HostConfig.RestartPolicy != original {
		return "uncertain"
	}
	if recovery.verify(x.ID, x.Name, running, &original) == verified {
		return "reverted"
	}
	return "uncertain"
}

func (x *change) replace(e, recovery engine) string {
	backup := "ndm-" + x.ID[:24]
	var config, host map[string]json.RawMessage
	if json.Unmarshal(x.raw["Config"], &config) != nil || json.Unmarshal(x.raw["HostConfig"], &host) != nil || config == nil || host == nil {
		return "refused"
	}
	newName := x.run.Name
	x.run.configure(config, host)
	config["HostConfig"], _ = json.Marshal(host)
	running := x.info.State.Status == "running"
	if running && !e.stop(x.ID, x.Name) {
		return "uncertain"
	}
	renamed := e.action(x.ID, "rename?name="+url.QueryEscape(backup))
	var next struct {
		ID       string
		Warnings []string
	}
	if renamed {
		status := e.request("POST", "/containers/create?name="+url.QueryEscape(newName), config, &next)
		if status == 0 {
			return "uncertain"
		}
		if status >= 200 && status < 300 {
			if !validID(next.ID) || next.ID == x.ID {
				return "uncertain"
			}
			created, ok := e.inspect(next.ID)
			if !ok || created.Name != "/"+newName || created.State.Status != "created" {
				return "uncertain"
			}
			if !x.run.matches(created) {
				if !recovery.remove(next.ID, newName) {
					return "uncertain"
				}
				return x.restore(recovery, backup, running)
			}
			if !running && len(next.Warnings) == 0 {
				r, ok := e.inspect(next.ID)
				if ok && r.State.Status == "created" && x.run.matches(r) && e.remove(x.ID, backup) {
					return "done"
				}
				return "uncertain"
			}
			if len(next.Warnings) == 0 {
				status = e.request("POST", "/containers/"+next.ID+"/start", nil, nil)
				if status == 0 {
					return "uncertain"
				}
			}
			if len(next.Warnings) == 0 && status >= 200 && status < 300 {
				result, started := e.verifyStart(next.ID, newName, true, nil)
				switch result {
				case pending:
					return "uncertain"
				case verified:
					verifiedNext := func(client engine) bool {
						r, ok := client.inspect(next.ID)
						return ok && started != "" && r.State.StartedAt == started && healthy(r) && x.run.matches(r)
					}
					if e.removeIf(x.ID, backup, func() bool { return verifiedNext(e) }) && verifiedNext(recovery) {
						return "done"
					}
					return "uncertain"
				}
			}
			r, ok := recovery.inspect(next.ID)
			if !ok || !x.run.matches(r) {
				return "uncertain"
			}
			if r.State.Status == "running" && !recovery.stop(next.ID, newName) || !recovery.remove(next.ID, newName) {
				return "uncertain"
			}
		}
	}
	return x.restore(recovery, backup, running)
}
func (x *change) restore(recovery engine, backup string, running bool) string {
	matches := func(r inspection, name string) bool {
		return r.Name == "/"+name && r.Image == x.info.Image && maps.EqualFunc(r.HostConfig.PortBindings, x.info.HostConfig.PortBindings, slices.Equal[[]binding]) &&
			sameEnv(r.Config.Env, x.info.Config.Env) &&
			r.HostConfig.ReadonlyRootfs == x.info.HostConfig.ReadonlyRootfs && r.HostConfig.NetworkMode == x.info.HostConfig.NetworkMode &&
			len(r.Mounts) == len(x.info.Mounts) && !slices.ContainsFunc(x.info.Mounts, func(m mount) bool { return !slices.Contains(r.Mounts, m) })
	}
	r, ok := recovery.inspect(x.ID)
	if !ok || r.State.Status != "exited" {
		return "uncertain"
	}
	if matches(r, backup) {
		if !recovery.action(x.ID, "rename?name="+url.QueryEscape(x.Name)) {
			return "uncertain"
		}
	} else if !matches(r, x.Name) {
		return "uncertain"
	}
	if !running {
		return "reverted"
	}
	if recovery.action(x.ID, "start") && recovery.verify(x.ID, x.Name, true, nil) == verified {
		r, ok = recovery.inspect(x.ID)
		if ok && healthy(r) && matches(r, x.Name) {
			return "reverted"
		}
	}
	return "uncertain"
}
