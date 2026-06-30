package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhammant/cryptarch/internal/model"
)

func TestExpandTargets(t *testing.T) {
	dir := t.TempDir()
	listFile := filepath.Join(dir, "targets.txt")
	contents := "host-a.example\n# a comment\n\nhost-b.example:8443\n"
	if err := os.WriteFile(listFile, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := expandTargets([]string{"plain.example", "@" + listFile})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"plain.example", "host-a.example", "host-b.example:8443"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("expandTargets = %v, want %v", got, want)
	}
}

func TestBreaches(t *testing.T) {
	r := model.Result{Assets: []model.Asset{{Severity: "HIGH"}, {Severity: "OK"}}}
	if !breaches(r, "high") {
		t.Error("HIGH asset should breach a high threshold")
	}
	if breaches(r, "critical") {
		t.Error("HIGH asset should not breach a critical threshold")
	}
}

func TestRunVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	if !strings.Contains(out.String(), "cryptarch") {
		t.Errorf("version output = %q", out.String())
	}
}

func TestRunNoArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
}
