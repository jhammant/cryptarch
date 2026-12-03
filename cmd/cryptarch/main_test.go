package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestParseCNSA(t *testing.T) {
	cases := map[string]model.CNSALevel{
		"": "", "1": model.CNSA1, "1.0": model.CNSA1, "2.0": model.CNSA2, "CNSA2": model.CNSA2,
	}
	for in, want := range cases {
		got, err := parseCNSA(in)
		if err != nil || got != want {
			t.Errorf("parseCNSA(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := parseCNSA("3"); err == nil {
		t.Error("parseCNSA(3) should fail")
	}
}

func TestCNSAShortfalls(t *testing.T) {
	// Arrange
	r := model.Result{Assets: []model.Asset{{Findings: []model.Finding{
		{CNSA: model.CNSA2}, {CNSA: model.CNSA1}, {CNSA: model.CNSANone}, {CNSA: model.CNSAUnknown},
	}}}}

	// Act / Assert
	if got := cnsaShortfalls(r, model.CNSA1); got != 2 {
		t.Errorf("shortfalls against CNSA 1.0 = %d, want 2 (none + unknown)", got)
	}
	if got := cnsaShortfalls(r, model.CNSA2); got != 3 {
		t.Errorf("shortfalls against CNSA 2.0 = %d, want 3", got)
	}
}

// End to end through the CLI: an RSA-2048 certificate fails a CNSA 1.0 gate.
func TestRunRequireCNSAFailsOnRSA2048Cert(t *testing.T) {
	// Arrange
	dir := t.TempDir()
	writeRSACert(t, filepath.Join(dir, "leaf.pem"), 2048)
	var out, errBuf bytes.Buffer

	// Act
	code := run([]string{"scan", "--certs", dir, "--require-cnsa", "1.0"}, &out, &errBuf)

	// Assert
	if code != 3 {
		t.Fatalf("exit code = %d, want 3\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "fall short of CNSA 1.0") {
		t.Errorf("stderr = %q", errBuf.String())
	}
	if !strings.Contains(out.String(), "CNSA lens") {
		t.Errorf("report should include the CNSA lens:\n%s", out.String())
	}
}

func TestRunRequireCNSARejectsBadLevel(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"scan", "--require-cnsa", "3", "example.com"}, &out, &errBuf); code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
}

func TestExplainShowsCNSA(t *testing.T) {
	// Arrange
	var out, errBuf bytes.Buffer

	// Act
	code := run([]string{"explain", "SecP384r1MLKEM1024", "X25519MLKEM768"}, &out, &errBuf)

	// Assert
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	got := out.String()
	if !strings.Contains(got, "cnsa suite:     CNSA 2.0") || !strings.Contains(got, "cnsa suite:     non-CNSA") {
		t.Errorf("explain output missing CNSA lines:\n%s", got)
	}
}

func writeRSACert(t *testing.T, path string, bits int) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}
