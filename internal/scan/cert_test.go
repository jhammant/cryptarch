package scan

import (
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

// caCertPEM builds a self-signed RSA CA certificate valid until notAfter.
func caCertPEM(t *testing.T, bits int, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Example Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A CA valid past 31 Dec 2031 with an RSA-2048 key is exactly the long-lived
// root of trust NSA's Dec 2026 advisory tells owners to deal with now.
func TestCertFileLongLivedCA(t *testing.T) {
	// Arrange
	path := filepath.Join(t.TempDir(), "root.pem")
	pemBytes := caCertPEM(t, 2048, time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	a := CertFile(path)[0]

	// Assert
	if a.Meta["cert_is_ca"] != "true" {
		t.Fatalf("cert_is_ca = %q", a.Meta["cert_is_ca"])
	}
	for _, f := range a.Findings {
		if !f.LongLivedTrust {
			t.Errorf("finding %s should be marked long-lived trust: %+v", f.Name(), f)
		}
	}
	key, _ := findByName(a.Findings, "RSA-2048")
	if key.CNSA != model.CNSANone || !strings.Contains(key.Detail, "root baseline") {
		t.Errorf("RSA-2048 CA key should be non-CNSA and below the root baseline: %+v", key)
	}
}

func TestCertFileShortLivedIsNotLongLivedTrust(t *testing.T) {
	// Arrange
	path := filepath.Join(t.TempDir(), "root.pem")
	pemBytes := caCertPEM(t, 3072, time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Act
	a := CertFile(path)[0]

	// Assert
	for _, f := range a.Findings {
		if f.LongLivedTrust {
			t.Errorf("certificate expiring 2029 should not be long-lived trust: %+v", f)
		}
	}
	key, _ := findByName(a.Findings, "RSA-3072")
	if key.CNSA != model.CNSA1 {
		t.Errorf("RSA-3072 key CNSA = %s, want 1.0", key.CNSA)
	}
}
