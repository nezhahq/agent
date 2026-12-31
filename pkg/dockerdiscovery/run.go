package dockerdiscovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"net/url"
	"reflect"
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
}

func portNumber(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && strconv.Itoa(int(n)) == s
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
	if json.Unmarshal([]byte(x.YAML), &next) != nil || reflect.DeepEqual(next, before) || !namePattern.MatchString(next.Name) || len(next.Name) > 255 ||
		len(next.Image) > 512 || !imagePattern.MatchString(next.Image) || strings.Contains(next.Image, "..") ||
		!slices.Contains([]string{"no", "always", "unless-stopped", "on-failure"}, next.Restart) {
		return false
	}
	if next.Restart != before.Restart {
		rest := before
		rest.Restart = next.Restart
		if reflect.DeepEqual(next, rest) {
			x.Value, x.before, x.after = next.Restart, before.Restart, next.Restart
			return !h.AutoRemove
		}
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
	for _, v := range next.Binds {
		parts := strings.Split(v, ":")
		if len(parts) < 2 || len(parts) > 3 || (!strings.HasPrefix(parts[0], "/") && !namePattern.MatchString(parts[0])) || !strings.HasPrefix(parts[1], "/") {
			return false
		}
	}
	for _, v := range next.Env {
		if strings.IndexByte(v, '=') <= 0 || strings.ContainsRune(v, 0) {
			return false
		}
	}
	next.restart = h.RestartPolicy
	if next.Restart != before.Restart {
		next.restart = policy{Name: next.Restart}
	}
	var image struct{ ID string }
	if !e.call("GET", "/images/"+url.PathEscape(next.Image)+"/json", nil, &image) || !strings.HasPrefix(image.ID, "sha256:") || !validID(image.ID[7:]) {
		return false
	}
	if next.Image == before.Image && image.ID != r.Image {
		x.conflict = true
		return false
	}
	next.imageID = image.ID
	x.run = &next
	x.resolved = next.imageID
	x.before, x.after = "run", "rebuild"
	x.pins = next.Ports
	return true
}

func (s runSpec) configure(config, host map[string]json.RawMessage) {
	config["Image"], _ = json.Marshal(s.Image)
	config["Env"], _ = json.Marshal(s.Env)
	host["Binds"], _ = json.Marshal(s.Binds)
	host["NetworkMode"], _ = json.Marshal(s.Network)
	host["RestartPolicy"], _ = json.Marshal(s.restart)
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

func (s runSpec) matches(r inspection) bool {
	h := r.HostConfig
	return r.Name == "/"+s.Name && r.Image == s.imageID && h.NetworkMode == s.Network &&
		h.RestartPolicy == s.restart && slices.Equal(h.Binds, s.Binds) && maps.EqualFunc(h.PortBindings, s.Ports, slices.Equal[[]binding])
}
