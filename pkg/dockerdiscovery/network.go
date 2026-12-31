package dockerdiscovery

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	pb "github.com/nezhahq/agent/proto"
)

// Keep the normalized vector comparable for change detection. Empty (no
// observation), [] (none) and "limit" (too many to send) are distinct.
type Ports string

func (p Ports) MarshalJSON() ([]byte, error) { return []byte(p), nil }

type port struct {
	IP          string `json:"a,omitempty"`
	PublicPort  uint16 `json:"u,omitempty"`
	PrivatePort uint16 `json:"d"`
	Type        string `json:"y"`
}

func bindings(raw json.RawMessage) Ports {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if len(raw) > 16<<10 || string(raw) == `"limit"` {
		return `"limit"`
	}
	var input []struct {
		IP                      string
		PublicPort, PrivatePort uint16
		Type                    string
	}
	if json.Unmarshal(raw, &input) != nil || input == nil {
		return ""
	}
	if len(input) > 64 {
		return `"limit"`
	}
	ports := make([]port, len(input))
	for i, p := range input {
		if p.PrivatePort == 0 || (p.Type != "tcp" && p.Type != "udp" && p.Type != "sctp") {
			return ""
		}
		if p.IP != "" {
			addr, err := netip.ParseAddr(p.IP)
			if err != nil || addr.Zone() != "" || p.PublicPort == 0 {
				return ""
			}
			p.IP = addr.String()
		}
		ports[i] = port(p)
	}
	slices.SortFunc(ports, func(a, b port) int {
		if a.PrivatePort != b.PrivatePort {
			return int(a.PrivatePort) - int(b.PrivatePort)
		}
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		if a.PublicPort != b.PublicPort {
			return int(a.PublicPort) - int(b.PublicPort)
		}
		return strings.Compare(a.IP, b.IP)
	})
	data, _ := json.Marshal(slices.Compact(ports))
	return Ports(data)
}

func mode(s string) string {
	if len(s) > 255 || !namePattern.MatchString(strings.TrimPrefix(s, "container:")) {
		return ""
	}
	return s
}

// Only changed rows need to expand the comparable port representation.
func ReportRows(rows []Container) []*pb.DockerRow {
	out := make([]*pb.DockerRow, 0, len(rows))
	for _, r := range rows {
		v := &pb.DockerRow{Id: r.ID, Name: r.Name, Image: r.Image, State: r.State, Health: r.Health, Started: r.Started, Created: r.Created, NetworkMode: r.Mode, Compose: r.Compose, Crash: r.Crash, Restarts: r.Restarts}
		if r.Ports != "" {
			b := &pb.DockerBindings{Limited: r.Ports == `"limit"`}
			var ports []port
			if !b.Limited && json.Unmarshal([]byte(r.Ports), &ports) == nil {
				for _, p := range ports {
					b.Ports = append(b.Ports, &pb.DockerPort{Ip: p.IP, PublicPort: uint32(p.PublicPort), PrivatePort: uint32(p.PrivatePort), Type: p.Type})
				}
			}
			v.Bindings = b
		}
		out = append(out, v)
	}
	return out
}
