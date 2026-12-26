package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"testing"
)

func TestAtomGitSelfUpdateInstallsFromLaterPage(t *testing.T) {
	t.Setenv("ATOMGIT_TOKEN", "")
	previousClient, previousPath := http.DefaultClient, executablePath
	t.Cleanup(func() { http.DefaultClient, executablePath = previousClient, previousPath })
	executablePath = installedAgent(t, "2.12.2")
	updateRepo = ""

	archive := updateArchive(t, agentBinaryName(), []byte("new agent"))
	name := fmt.Sprintf("nezha-agent_%s_%s.zip", runtime.GOOS, runtime.GOARCH)
	releases := "/api/v5/repos/" + atomGitUpdateRepo + "/releases"
	var downloads int
	http.DefaultClient = &http.Client{Transport: httpProbeResponseTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Host != "api.atomgit.com" {
			return nil, fmt.Errorf("unexpected request: %s %s", req.Method, req.URL)
		}
		response := &http.Response{Request: req, StatusCode: http.StatusOK, Header: make(http.Header)}
		switch req.URL.Path {
		case releases:
			// The mirror lists older releases first. Only page two has an upgrade.
			var tag string
			switch req.URL.Query().Get("page") {
			case "", "1":
				tag = "v2.4.0"
			case "2":
				tag = "v2.12.3"
			default:
				return nil, fmt.Errorf("unexpected page: %s", req.URL)
			}
			response.Header.Set("Content-Type", "application/json")
			response.Header.Set("total_page", "2")
			url := "https://api.atomgit.com/" + atomGitUpdateRepo + "/releases/download/" + tag + "/" + name
			body := fmt.Sprintf(`[{"tag_name":%q,"assets":[{"name":%q,"size":%d,"browser_download_url":%q}]}]`, tag, name, len(archive), url)
			response.Body = io.NopCloser(bytes.NewBufferString(body))
		case releases + "/v2.12.3/attach_files/" + name + "/download":
			downloads++
			data := archive
			if downloads == 1 {
				data = archive[:len(archive)-1]
			}
			response.Body = io.NopCloser(bytes.NewReader(data))
		default:
			return nil, fmt.Errorf("unexpected download: %s", req.URL)
		}
		return response, nil
	})}

	config := updateConfigTuple{useAtomGitToUpgrade: true}
	if restart := doSelfUpdate(config, false); restart || downloads != 1 {
		t.Fatalf("truncated download: restart=%v downloads=%d", restart, downloads)
	}
	requireExecutable(t, executablePath, "old binary")
	if restart := doSelfUpdate(config, false); !restart || downloads != 2 {
		t.Fatalf("retry: restart=%v downloads=%d", restart, downloads)
	}
	requireExecutable(t, executablePath, "new agent")
}
