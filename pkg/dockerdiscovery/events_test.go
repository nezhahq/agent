package dockerdiscovery

import "testing"

func TestDockerEventFilter(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"Type":"container","Action":"health_status: healthy"}`: true,
		`{"Type":"container","Action":"destroy"}`:                true,
		`{"Type":"container","Action":"exec_start: ignored"}`:    false,
		`{"Type":"image","Action":"create"}`:                     false,
	} {
		if got, err := parseEvent([]byte(raw), &signalEvent{}); err != nil || got != want {
			t.Fatal(raw)
		}
	}
	for _, bad := range []string{
		"not json",
		`{"Type":"container","Action":"start","timeNano":"bad"}`,
		`{"Type":"container","Action":"die","Actor":{"Attributes":{"exitCode":{}}}}`,
	} {
		if _, err := parseEvent([]byte(bad), &signalEvent{}); err == nil {
			t.Fatal("must end untrusted stream")
		}
	}
}
