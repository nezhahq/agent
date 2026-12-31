package dockerdiscovery

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRunProjection(t *testing.T) {
	x := change{DockerOperation: DockerOperation{Name: "cache"}}
	x.info.Config.Image = "demo:1"
	x.info.Config.Env = []string{"TOKEN=demo"}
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
	b, _ := json.Marshal(spec)
	x.YAML = string(b)
	x.Revision = x.revision
	if !x.prepareRun(engine{}) || x.run != nil || x.Value != "always" {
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
