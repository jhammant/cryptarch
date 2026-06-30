package scan

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
)

// startTLSServer starts a local HTTPS server using the supplied certificate and
// returns its host:port address.
func startTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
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
