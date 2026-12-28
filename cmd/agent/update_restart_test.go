package main

import (
	"reflect"
	"testing"
)

func TestServiceDependenciesForPlatform(t *testing.T) {
	cases := []struct {
		platform string
		want     []string
	}{
		{
			platform: "linux-systemd",
			want:     []string{"After=network-online.target time-sync.target"},
		},
		{platform: "linux-openrc", want: nil},
		{platform: "linux-procd", want: nil},
		{platform: "unix-systemv", want: nil},
		{platform: "windows-service", want: nil},
		{platform: "darwin-launchd", want: nil},
		{platform: "", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.platform, func(t *testing.T) {
			got := serviceDependenciesForPlatform(tc.platform)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("serviceDependenciesForPlatform(%q) = %v, want %v", tc.platform, got, tc.want)
			}
		})
	}
}

func TestBuildUpdateExecArgs(t *testing.T) {
	if got := buildUpdateExecArgs("/opt/nezha/agent/nezha-agent", []string{"nezha-agent", "-c", "config.yml"}); !reflect.DeepEqual(got, []string{"nezha-agent", "-c", "config.yml"}) {
		t.Fatalf("unexpected args: %v", got)
	}
	if got := buildUpdateExecArgs("/opt/nezha/agent/nezha-agent", nil); !reflect.DeepEqual(got, []string{"/opt/nezha/agent/nezha-agent"}) {
		t.Fatalf("unexpected fallback args: %v", got)
	}
}
