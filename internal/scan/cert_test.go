package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jhammant/cryptarch/internal/model"
)

func TestCertFileRSA(t *testing.T) {
	_, pem := rsaCert(t, "rsa.example")
	path := filepath.Join(t.TempDir(), "rsa.pem")
	if err := os.WriteFile(path, pem, 0o600); err != nil {
		t.Fatal(err)
	}

	assets := CertFile(path)
	if len(assets) != 1 {
		t.Fatalf("want 1 asset, got %d", len(assets))
	}
	a := assets[0]
	if a.Type != model.AssetCertificate {
		t.Errorf("type = %s", a.Type)
	}
	f, ok := findByAlgo(a.Findings, "RSA")
	if !ok {
		t.Fatalf("no RSA finding in %+v", a.Findings)
	}
	if f.Quantum != model.QuantumBroken {
		t.Errorf("RSA quantum = %s, want broken", f.Quantum)
	}
	if a.Meta["cert_subject"] != "rsa.example" {
		t.Errorf("subject = %q", a.Meta["cert_subject"])
	}
}

func TestCertFileECDSA(t *testing.T) {
	_, pem := ecdsaCert(t, "ecdsa.example")
	path := filepath.Join(t.TempDir(), "ecdsa.pem")
	if err := os.WriteFile(path, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	assets := CertFile(path)
	f, ok := findByAlgo(assets[0].Findings, "ECDSA")
	if !ok {
		t.Fatalf("no ECDSA finding in %+v", assets[0].Findings)
	}
	if f.Variant != "P-256" {
		t.Errorf("variant = %q, want P-256", f.Variant)
	}
}

func TestCertBundle(t *testing.T) {
	_, pem1 := rsaCert(t, "one.example")
	_, pem2 := ecdsaCert(t, "two.example")
	bundle := append(append([]byte{}, pem1...), pem2...)
	path := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	assets := CertFile(path)
	if len(assets) != 2 {
		t.Fatalf("want 2 certs from bundle, got %d", len(assets))
	}
}

func TestCertDir(t *testing.T) {
	dir := t.TempDir()
	_, pem := rsaCert(t, "dir.example")
	if err := os.WriteFile(filepath.Join(dir, "a.crt"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	assets := CertDir(dir)
	if len(assets) != 1 {
		t.Fatalf("want 1 asset (only .crt), got %d", len(assets))
	}
}

func TestCertFileMissing(t *testing.T) {
	assets := CertFile(filepath.Join(t.TempDir(), "nope.pem"))
	if len(assets) != 1 || len(assets[0].Errors) == 0 {
		t.Fatalf("expected an error asset, got %+v", assets)
	}
}
