package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIStdinToStdoutAndStats(t *testing.T) {
	var stdout, stderr bytes.Buffer
	in := strings.NewReader("connect 10.0.0.5 user=ops@acme.io\nretry 10.0.0.5\n")

	code := run([]string{"--stats"}, in, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	wantOut := "connect <IP_1> user=<EMAIL_1>\nretry <IP_1>\n"
	if stdout.String() != wantOut {
		t.Fatalf("stdout = %q, want %q", stdout.String(), wantOut)
	}
	if !strings.Contains(stderr.String(), "3 redactions (2 unique secrets)") {
		t.Fatalf("unexpected stats stderr: %s", stderr.String())
	}
}

func TestCLICheckModeJSON(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, []byte("ok line\nclient 192.168.1.44\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--check", "--json", logPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr = %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("check mode should not write to stdout, got %q", stdout.String())
	}

	var report struct {
		Clean           bool `json:"clean"`
		TotalRedactions int  `json:"total_redactions"`
		Findings        []struct {
			Line        int    `json:"line"`
			Category    string `json:"category"`
			Placeholder string `json:"placeholder"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stderr.Bytes(), &report); err != nil {
		t.Fatalf("invalid json report: %v\n%s", err, stderr.String())
	}
	if report.Clean || report.TotalRedactions != 1 || len(report.Findings) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Findings[0].Line != 2 || report.Findings[0].Category != "ip" {
		t.Fatalf("unexpected finding: %+v", report.Findings[0])
	}
}

func TestCLIInPlaceAndMapUnscrub(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "prod.log")
	mapPath := filepath.Join(dir, "scrub.map.json")
	original := "host=10.1.2.3 email=alice@corp.io\n"
	if err := os.WriteFile(target, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-i", "--map-out", mapPath, target}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("in-place exit code = %d, stderr = %s", code, stderr.String())
	}

	scrubbedBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(scrubbedBytes) != "host=<IP_1> email=<EMAIL_1>\n" {
		t.Fatalf("scrubbed file = %q", string(scrubbedBytes))
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("file permissions changed: got %o, want 0640", info.Mode().Perm())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--unscrub", mapPath, target}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("unscrub exit code = %d, stderr = %s", code, stderr.String())
	}
	if stdout.String() != original {
		t.Fatalf("unscrubbed = %q, want %q", stdout.String(), original)
	}
}

func TestCLIConfigAndCustomRule(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := `{
  "allow": ["10.9.9.9"],
  "custom_rules": [
    {"name": "ticket", "tag": "TICKET", "pattern": "SEC-[0-9]{4}"}
  ]
}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	in := strings.NewReader("ref=SEC-4040 allow=10.9.9.9 ip=10.9.9.8\n")
	code := run([]string{"--config", cfgPath}, in, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	want := "ref=<TICKET_1> allow=10.9.9.9 ip=<IP_1>\n"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}
