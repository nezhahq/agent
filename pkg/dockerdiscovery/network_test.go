package dockerdiscovery

import (
	"strings"
	"testing"
)

func TestDockerNetwork(t *testing.T) {
	a := `{"PrivatePort":80,"PublicPort":8080,"IP":"::1","Type":"tcp","Ignored":"PRIVATE"}`
	b := `{"PrivatePort":80,"PublicPort":8080,"IP":"127.0.0.1","Type":"tcp"}`
	c := `{"PrivatePort":53,"Type":"udp"}`
	parse := func(s string) Ports { return bindings([]byte(s)) }
	ports := parse("[" + a + "," + b + "," + c + "]")
	if !strings.Contains(string(ports), `"a":"::1","u":8080,"d":80,"y":"tcp"`) || strings.Contains(string(ports), "PRIVATE") || ports != parse("["+c+","+b+","+a+","+a+"]") {
		t.Fatal(ports)
	}
	for _, s := range []string{"null", "{}", `[{"PrivatePort":0}]`, strings.Replace("["+a+"]", "::1", "private", 1), strings.Replace("["+a+"]", "8080", "99999", 1)} {
		if parse(s) != "" {
			t.Fatal(s)
		}
	}
	if parse("[]") != "[]" || parse("["+strings.Repeat(a+",", 64)+b+"]") != `"limit"` {
		t.Fatal("missing/limit")
	}
	for _, s := range []string{"bridge", "host", "none", "default", "lab_net", "container:worker"} {
		if mode(s) != s {
			t.Fatal(s)
		}
	}
	if mode("container:") != "" || mode("/private") != "" {
		t.Fatal("invalid network")
	}
}
