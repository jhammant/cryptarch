package scan

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
)

// startTLSServer starts a local HTTPS server using the supplied certificate and
// returns its host:port address.
func startTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	return startTLSServerWith(t, &tls.Config{Certificates: []tls.Certificate{cert}})
}

// startTLSServerWith starts a local HTTPS server with a caller-supplied TLS
// config, so tests can control exactly which key-exchange groups it accepts.
func startTLSServerWith(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = cfg
	// Probes that offer a group the server refuses fail by design; keep their
	// handshake errors out of the test output.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestTLSScanRSAEndpoint(t *testing.T) {
	cert, _ := rsaCert(t, "localhost")
	addr := startTLSServer(t, cert)

	a := TLS(addr, 5*time.Second)
	if len(a.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", a.Errors)
	}
	if a.Meta["tls_version"] != "TLS 1.3" {
		t.Errorf("tls_version = %q, want TLS 1.3", a.Meta["tls_version"])
	}

	// The RSA leaf key must be flagged as a broken signature primitive.
	rsaF, ok := findByAlgo(a.Findings, "RSA")
	if !ok {
		t.Fatalf("no RSA finding: %+v", a.Findings)
	}
	if rsaF.Quantum != model.QuantumBroken || rsaF.Role != model.RoleSignature {
		t.Errorf("RSA finding = %+v", rsaF)
	}

	// Go's TLS stack negotiates X25519MLKEM768, so the PQ probe must succeed.
	pqF, ok := findByAlgo(a.Findings, "ML-KEM")
	if !ok {
		t.Fatalf("expected ML-KEM finding, got %+v (meta=%v)", a.Findings, a.Meta)
	}
	if pqF.Quantum != model.QuantumSafe {
		t.Errorf("ML-KEM quantum = %s, want safe", pqF.Quantum)
	}

	// Classical ECDHE is still accepted, which must also be recorded as broken.
	ecdh, ok := findByAlgo(a.Findings, "ECDH")
	if !ok || ecdh.Quantum != model.QuantumBroken {
		t.Errorf("expected broken ECDH finding, got %+v", a.Findings)
	}
}

func TestTLSScanUnreachable(t *testing.T) {
	// Port 1 is reserved and never listening; expect a clean error asset.
	a := TLS("127.0.0.1:1", time.Second)
	if len(a.Errors) == 0 {
		t.Fatal("expected a handshake error")
	}
	if a.Type != model.AssetTLSEndpoint {
		t.Errorf("type = %s", a.Type)
	}
}

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantAddr string
	}{
		{"example.com", "example.com", "example.com:443"},
		{"example.com:8443", "example.com", "example.com:8443"},
		{"https://example.com/path", "example.com", "example.com:443"},
		{"https://example.com:9000/x?y=1", "example.com", "example.com:9000"},
	}
	for _, c := range cases {
		h, addr := splitTarget(c.in, "443")
		if h != c.wantHost || addr != c.wantAddr {
			t.Errorf("splitTarget(%q) = (%q,%q), want (%q,%q)", c.in, h, addr, c.wantHost, c.wantAddr)
		}
	}
}

func TestExposureOf(t *testing.T) {
	cases := map[string]model.Exposure{
		"example.com": model.ExposureInternet,
		"8.8.8.8":     model.ExposureInternet,
		"localhost":   model.ExposureInternal,
		"127.0.0.1":   model.ExposureInternal,
		"10.0.0.5":    model.ExposureInternal,
		"192.168.1.1": model.ExposureInternal,
	}
	for host, want := range cases {
		if got := exposureOf(host); got != want {
			t.Errorf("exposureOf(%q) = %s, want %s", host, got, want)
		}
	}
}

// findByName returns the finding whose rendered name matches exactly.
func findByName(findings []model.Finding, name string) (model.Finding, bool) {
	for _, f := range findings {
		if f.Name() == name {
			return f, true
		}
	}
	return model.Finding{}, false
}

// Go 1.26's TLS server accepts all three RFC 10024 hybrids by default. Each
// must be reported on its own, and only SecP384r1MLKEM1024 counts as CNSA 2.0.
func TestTLSScanReportsEachRFC10024Hybrid(t *testing.T) {
	// Arrange
	cert, _ := ecdsaCert(t, "localhost")
	addr := startTLSServer(t, cert)

	// Act
	a := TLS(addr, 5*time.Second)

	// Assert
	if got, want := a.Meta["pq_groups"], "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"; got != want {
		t.Errorf("pq_groups = %q, want %q", got, want)
	}
	if a.Meta["cnsa2_kex"] != "yes" {
		t.Errorf("cnsa2_kex = %q, want yes", a.Meta["cnsa2_kex"])
	}
	cnsa, ok := findByName(a.Findings, "ML-KEM (hybrid)-SecP384r1MLKEM1024")
	if !ok || cnsa.CNSA != model.CNSA2 || cnsa.Quantum != model.QuantumSafe {
		t.Errorf("want CNSA 2.0 SecP384r1MLKEM1024 finding, got %+v", a.Findings)
	}
	x25519, ok := findByName(a.Findings, "ML-KEM (hybrid)-X25519MLKEM768")
	if !ok || x25519.CNSA != model.CNSANone || x25519.Quantum != model.QuantumSafe {
		t.Errorf("want quantum-safe but non-CNSA X25519MLKEM768 finding, got %+v", a.Findings)
	}
}

// A server set up the way NSA PP-26-4956 asks (CNSA 2.0 hybrid plus a CNSA 1.0
// classical fallback, weaker curves removed) must show no weak curves.
func TestTLSScanCNSAConfiguredServer(t *testing.T) {
	// Arrange
	cert, _ := ecdsaCert(t, "localhost")
	addr := startTLSServerWith(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
	})

	// Act
	a := TLS(addr, 5*time.Second)

	// Assert
	if a.Meta["pq_groups"] != "SecP384r1MLKEM1024" || a.Meta["classical_groups"] != "P-384" {
		t.Errorf("groups = pq %q classical %q", a.Meta["pq_groups"], a.Meta["classical_groups"])
	}
	if a.Meta["cnsa2_kex"] != "yes" {
		t.Errorf("cnsa2_kex = %q, want yes", a.Meta["cnsa2_kex"])
	}
	p384, ok := findByName(a.Findings, "ECDH-P-384")
	if !ok || p384.CNSA != model.CNSA1 || p384.Quantum != model.QuantumBroken {
		t.Errorf("want CNSA 1.0 (still quantum-broken) P-384 fallback, got %+v", a.Findings)
	}
	if _, ok := findByName(a.Findings, "ECDH-X25519"); ok {
		t.Errorf("X25519 was not offered by the server but was reported: %+v", a.Findings)
	}
}

// A classical-only server: no PQ groups, and the weaker curves are flagged for
// removal.
func TestTLSScanClassicalOnlyServer(t *testing.T) {
	// Arrange
	cert, _ := ecdsaCert(t, "localhost")
	addr := startTLSServerWith(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})

	// Act
	a := TLS(addr, 5*time.Second)

	// Assert
	if a.Meta["pq_hybrid"] != "no" || a.Meta["pq_groups"] != "none" || a.Meta["cnsa2_kex"] != "no" {
		t.Errorf("meta = %v", a.Meta)
	}
	x, ok := findByName(a.Findings, "ECDH-X25519")
	if !ok || x.CNSA != model.CNSANone || !strings.Contains(x.Detail, "remove") {
		t.Errorf("want non-CNSA X25519 finding flagged for removal, got %+v", a.Findings)
	}
}
