package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"time"

	"github.com/jhammant/cryptarch/internal/classify"
	"github.com/jhammant/cryptarch/internal/model"
)

// DefaultTimeout is used when a scan is given no per-target deadline.
const DefaultTimeout = 8 * time.Second

// TLS connects to a TLS endpoint, records the negotiated parameters and probes
// separately for classical and post-quantum key exchange support. The returned
// asset always has its Target and Type set, even on failure (errors are
// attached rather than thrown away, so a sweep over many hosts stays useful).
func TLS(target string, timeout time.Duration) model.Asset {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	host, addr := splitTarget(target, "443")
	a := model.Asset{
		Type:     model.AssetTLSEndpoint,
		Target:   addr,
		Exposure: exposureOf(host),
		Meta:     map[string]string{},
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we inspect crypto, we don't assert trust
		MinVersion:         tls.VersionTLS10,
	})
	if err != nil {
		a.Errors = append(a.Errors, "tls handshake: "+err.Error())
		return a
	}
	defer conn.Close()
	state := conn.ConnectionState()

	a.Meta["tls_version"] = tlsVersionName(state.Version)
	a.Meta["cipher_suite"] = tls.CipherSuiteName(state.CipherSuite)
	if state.Version < tls.VersionTLS12 {
		a.Findings = append(a.Findings, model.Finding{
			Algorithm: "TLS", Variant: tlsVersionName(state.Version),
			Role: model.RoleUnknown, Quantum: model.QuantumWeakened,
			Detail: "Obsolete TLS version, deprecated independent of quantum",
		})
	}

	// Leaf certificate: its public key is what authenticates the endpoint.
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		a.Findings = append(a.Findings, certPublicKey(leaf))
		a.Meta["cert_subject"] = leaf.Subject.CommonName
		a.Meta["cert_issuer"] = leaf.Issuer.CommonName
		a.Meta["cert_expiry"] = leaf.NotAfter.UTC().Format("2006-01-02")
		a.Meta["cert_sig_algo"] = leaf.SignatureAlgorithm.String()
	}

	// Bulk cipher + handshake hash, parsed out of the negotiated suite name.
	suite := tls.CipherSuiteName(state.CipherSuite)
	if c := cipherFromSuite(suite); c != nil {
		a.Findings = append(a.Findings, *c)
	}

	// Key exchange: probe what the server will actually do.
	classical := probeKEX(dialer, host, addr, classicalCurves, tls.VersionTLS12)
	pq := probeKEX(dialer, host, addr, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13)
	switch {
	case pq && classical:
		a.Meta["pq_hybrid"] = "available-but-classical-still-accepted"
		a.Findings = append(a.Findings, classify.KeyExchange("X25519MLKEM768"))
		a.Findings = append(a.Findings, classicalKEX())
	case pq && !classical:
		a.Meta["pq_hybrid"] = "enforced"
		a.Findings = append(a.Findings, classify.KeyExchange("X25519MLKEM768"))
	default:
		a.Meta["pq_hybrid"] = "no"
		a.Findings = append(a.Findings, classicalKEX())
	}

	return a
}

// classicalCurves are the widely deployed pre-quantum groups.
var classicalCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// probeKEX reports whether the server completes a handshake when offered only
// the given key-exchange groups.
func probeKEX(dialer *net.Dialer, host, addr string, curves []tls.CurveID, min uint16) bool {
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         min,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
	})
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func classicalKEX() model.Finding {
	f := classify.KeyExchange("ECDHE")
	f.Variant = ""
	f.Detail = "Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum"
	return f
}

func certPublicKey(c *x509.Certificate) model.Finding {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return classify.PublicKey("RSA", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return classify.PublicKey("ECDSA", pub.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return classify.PublicKey("Ed25519", 256)
	default:
		return classify.PublicKey(c.PublicKeyAlgorithm.String(), 0)
	}
}

// cipherFromSuite extracts the symmetric cipher from a cipher-suite name. The
// handshake hash is implied by the suite but is not itself a migration concern,
// so we only surface the bulk cipher here.
func cipherFromSuite(suite string) *model.Finding {
	u := strings.ToUpper(suite)
	switch {
	case strings.Contains(u, "CHACHA20"):
		f := classify.SymmetricCipher("CHACHA20")
		return &f
	case strings.Contains(u, "AES_256") || strings.Contains(u, "AES256"):
		f := classify.SymmetricCipher("AES_256")
		return &f
	case strings.Contains(u, "AES_128") || strings.Contains(u, "AES128"):
		f := classify.SymmetricCipher("AES_128")
		return &f
	case strings.Contains(u, "3DES"):
		f := classify.SymmetricCipher("3DES")
		return &f
	case strings.Contains(u, "RC4"):
		f := classify.SymmetricCipher("RC4")
		return &f
	}
	return nil
}

func splitTarget(target, defPort string) (host, addr string) {
	t := target
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, net.JoinHostPort(h, p)
	}
	return t, net.JoinHostPort(t, defPort)
}

func exposureOf(host string) model.Exposure {
	if host == "localhost" {
		return model.ExposureInternal
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return model.ExposureInternal
		}
		return model.ExposureInternet
	}
	return model.ExposureInternet
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return "unknown"
}
