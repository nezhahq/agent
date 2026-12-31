package dockerdiscovery

import "testing"

func TestDockerEventFilter(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"Type":"container","Action":"health_status: healthy"}`: true,
		`{"Type":"container","Action":"destroy"}`:                true,
		`{"Type":"container","Action":"exec_start: ignored"}`:    false,
		`{"Type":"image","Action":"create"}`:                     false,
	} {
		if got, err := relevant([]byte(raw)); err != nil || got != want {
			t.Fatal(raw)
		}
	}
	if _, err := relevant([]byte("not json")); err == nil {
		t.Fatal("invalid hint")
	}
	for _, bad := range []string{
		`{"Type":"container","Action":"start","timeNano":"bad"}`,
		`{"Type":"container","Action":"die","Actor":{"Attributes":{"exitCode":{}}}}`,
	} {
		if _, err := relevant([]byte(bad)); err == nil {
			t.Fatal("must end untrusted stream")
		}
	}
}
