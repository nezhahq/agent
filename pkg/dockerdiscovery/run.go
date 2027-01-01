package dockerdiscovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Project only editable fields into the existing revision-bound document.
// Never accept an arbitrary Engine Config or HostConfig from the browser.
type runSpec struct {
	Name    string               `json:"container_name"`
	Image   string               `json:"image"`
	Network string               `json:"network_mode"`
	Restart string               `json:"restart"`
	Env     []string             `json:"environment"`
	Binds   []string             `json:"volumes"`
	Ports   map[string][]binding `json:"ports"`
	imageID string
	restart policy
	mounts  map[string]mount
}

func portNumber(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && strconv.Itoa(int(n)) == s
}

// Docker can reorder environment entries while merging the image defaults.
// Compare whole assignments so values containing '=' stay intact.
func sameEnv(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	return slices.Equal(a, b) || slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func (s runSpec) matchesOptions(r inspection) bool {
	h := r.HostConfig
	return s.Network == h.NetworkMode && sameEnv(s.Env, r.Config.Env) &&
		slices.Equal(s.Binds, h.Binds) && maps.EqualFunc(s.Ports, h.PortBindings, slices.Equal[[]binding])
}

type launchSettings struct {
	Cmd, Entrypoint []string
	WorkingDir      string
	Healthcheck     map[string]json.RawMessage
}

// Inspect merges image defaults into the effective container settings. If
// defaults change, only replay values distinguishable from those defaults.
func (current launchSettings) canReplay(from, to launchSettings) bool {
	if !slices.Equal(from.Cmd, to.Cmd) && (len(current.Cmd) == 0 || slices.Equal(current.Cmd, from.Cmd)) ||
		!slices.Equal(from.Entrypoint, to.Entrypoint) && (len(current.Entrypoint) == 0 || slices.Equal(current.Entrypoint, from.Entrypoint)) ||
		from.WorkingDir != to.WorkingDir && (current.WorkingDir == "" || current.WorkingDir == from.WorkingDir || current.WorkingDir == "/" && from.WorkingDir == "") {
		return false
	}
	for _, fields := range []map[string]json.RawMessage{from.Healthcheck, to.Healthcheck} {
		for key := range fields {
			if !bytes.Equal(from.Healthcheck[key], to.Healthcheck[key]) && (current.Healthcheck[key] == nil || bytes.Equal(current.Healthcheck[key], from.Healthcheck[key])) {
				return false
			}
		}
	}
	return true
}

func (x *change) prepareRun(e engine) bool {
	r := x.info
	h := r.HostConfig
	before := runSpec{Name: x.Name, Image: r.Config.Image, Network: h.NetworkMode, Restart: h.RestartPolicy.Name, Env: r.Config.Env, Binds: h.Binds, Ports: h.PortBindings}
	x.beforeYAML, _ = json.Marshal(before)
	state, _ := json.Marshal([]any{x.ID, x.Name, r.Image, x.raw["Config"], x.raw["HostConfig"], x.raw["Mounts"]})
	sum := sha256.Sum256(state)
	x.revision = hex.EncodeToString(sum[:])
	if x.YAML == "" {
		return len(x.beforeYAML) <= maxEditBytes
	}
	if x.Revision != x.revision {
		x.conflict = true
		return false
	}
	var next runSpec
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(x.YAML), &fields) != nil || len(fields) != 7 {
		return false
	}
	for _, k := range []string{"container_name", "image", "network_mode", "restart", "environment", "volumes", "ports"} {
		if fields[k] == nil {
			return false
		}
	}
	if json.Unmarshal([]byte(x.YAML), &next) != nil || !namePattern.MatchString(next.Name) || len(next.Name) > 255 ||
		len(next.Image) > 512 || !imagePattern.MatchString(next.Image) || strings.Contains(next.Image, "..") ||
		!slices.Contains([]string{"no", "always", "unless-stopped", "on-failure"}, next.Restart) {
		return false
	}
	// Docker and the editor can encode an empty list as either null or [].
	if next.Name == before.Name && next.Image == before.Image && next.matchesOptions(r) {
		x.before, x.after = before.Restart, next.Restart
		return !h.AutoRemove && next.Restart != before.Restart
	}
	if !r.replayable() || !slices.Contains([]string{"default", "bridge", "none", "host"}, next.Network) ||
		(next.Network == "host" || next.Network == "none") && len(next.Ports) > 0 {
		return false
	}
	for key, bindings := range next.Ports {
		port, proto, _ := strings.Cut(key, "/")
		if !portNumber(port) || (proto != "tcp" && proto != "udp") || len(bindings) == 0 {
			return false
		}
		for _, b := range bindings {
			if b.HostIp != "" && net.ParseIP(b.HostIp) == nil || !portNumber(b.HostPort) {
				return false
			}
		}
	}
	next.restart = h.RestartPolicy
	if next.Restart != before.Restart {
		next.restart = policy{Name: next.Restart}
	}
	type imageInfo struct {
		ID     string
		Config struct {
			launchSettings
			Env     []string
			Volumes map[string]struct{}
		}
	}
	var image imageInfo
	if !e.call("GET", "/images/"+url.PathEscape(next.Image)+"/json", nil, &image) || !strings.HasPrefix(image.ID, "sha256:") || !validID(image.ID[7:]) {
		return false
	}
	if next.Image == before.Image && image.ID != r.Image {
		x.conflict = true
		return false
	}
	if image.ID != r.Image {
		var old imageInfo
		if !e.call("GET", "/images/"+r.Image+"/json", nil, &old) || old.ID != r.Image || !r.Config.canReplay(old.Config.launchSettings, image.Config.launchSettings) {
			return false
		}
	}
	if !next.bindDefaults(r, image.Config.Env, image.Config.Volumes) {
		return false
	}
	next.imageID = image.ID
	x.run = &next
	x.resolved = next.imageID
	x.before, x.after = "run", "rebuild"
	return true
}

func (s runSpec) configure(config, host map[string]json.RawMessage) {
	config["Image"], _ = json.Marshal(s.Image)
	config["Env"], _ = json.Marshal(s.Env)
	host["Binds"], _ = json.Marshal(s.Binds)
	host["NetworkMode"], _ = json.Marshal(s.Network)
	host["RestartPolicy"], _ = json.Marshal(s.restart)
	host["PortBindings"], _ = json.Marshal(s.Ports)
	exposed := map[string]struct{}{}
	json.Unmarshal(config["ExposedPorts"], &exposed)
	if exposed == nil {
		exposed = map[string]struct{}{}
	}
	for k := range s.Ports {
		exposed[k] = struct{}{}
	}
	config["ExposedPorts"], _ = json.Marshal(exposed)
}

// Docker fills missing environment variables and creates anonymous volumes
// for unbound declarations. Refuse these implicit changes before stopping.
func (s *runSpec) bindDefaults(original inspection, defaults []string, volumes map[string]struct{}) bool {
	keys := make(map[string]bool, len(s.Env))
	for _, value := range s.Env {
		key, _, ok := strings.Cut(value, "=")
		if !ok || key == "" || keys[key] || strings.ContainsRune(value, 0) {
			return false
		}
		keys[key] = true
	}
	for _, value := range defaults {
		key, _, _ := strings.Cut(value, "=")
		if !keys[key] {
			return false
		}
	}
	s.mounts = make(map[string]mount)
	add := func(kind, source, dest string, rw bool) bool {
		if !strings.HasPrefix(dest, "/") || s.mounts[dest].Type != "" {
			return false
		}
		m := mount{Type: kind, Destination: dest, RW: rw}
		switch {
		case kind == "bind" && strings.HasPrefix(source, "/"):
			m.Source = source
		case kind == "volume" && namePattern.MatchString(source):
			m.Name = source
		default:
			return false
		}
		s.mounts[dest] = m
		return true
	}
	for _, spec := range original.HostConfig.Mounts {
		if !add(spec.Type, spec.Source, spec.Target, !spec.ReadOnly) {
			return false
		}
	}
	for _, v := range s.Binds {
		source, target, _ := strings.Cut(v, ":")
		dest, mode, _ := strings.Cut(target, ":")
		kind := "volume"
		if strings.HasPrefix(source, "/") {
			kind = "bind"
		}
		if mode != "" && mode != "rw" && mode != "ro" || !add(kind, source, dest, mode != "ro") {
			return false
		}
	}
	for _, declarations := range []map[string]struct{}{volumes, original.Config.Volumes} {
		for dest := range declarations {
			if s.mounts[dest].Type == "" {
				return false
			}
		}
	}
	return true
}

func (s runSpec) matches(r inspection) bool {
	if r.Name != "/"+s.Name || r.Image != s.imageID || r.HostConfig.RestartPolicy != s.restart ||
		!s.matchesOptions(r) || len(r.Mounts) != len(s.mounts) {
		return false
	}
	seen := make(map[string]bool, len(r.Mounts))
	for _, m := range r.Mounts {
		if m.Type == "volume" {
			m.Source = "" // Engine-private backing path. The volume name is its identity.
		}
		expected, ok := s.mounts[m.Destination]
		if !ok || seen[m.Destination] || m != expected {
			return false
		}
		seen[m.Destination] = true
	}
	return true
}
