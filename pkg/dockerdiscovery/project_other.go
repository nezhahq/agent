//go:build !linux

package dockerdiscovery

type projectOperation struct {
	names                      []string
	replicas                   int
	socket, revision, resolved string
	dir, service               string
	beforeYAML                 []byte
	conflict                   bool
}

func (x *change) project(engine) bool          { return false }
func (x *change) summary(*DockerReply)         {}
func (x *change) deploy(engine, engine) string { return "refused" }
