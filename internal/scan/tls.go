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
		a.Findings = append(a.Findings, markLongLived(certPublicKey(leaf), leaf.NotAfter))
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

	// Key exchange: probe each group on its own, so the inventory says exactly
	// which hybrids are on offer and which weaker classical curves are still
	// accepted (NSA PP-26-4956 step 2: enable PQC, remove weaker curves).
	var pq, classical []string
	for _, g := range hybridGroups {
		if probeKEX(dialer, host, addr, []tls.CurveID{g.id}, tls.VersionTLS13) {
			pq = append(pq, g.name)
			a.Findings = append(a.Findings, classify.KeyExchange(g.name))
		}
	}
	for _, g := range classicalGroups {
		if probeKEX(dialer, host, addr, []tls.CurveID{g.id}, tls.VersionTLS12) {
			classical = append(classical, g.name)
			a.Findings = append(a.Findings, classicalKEX(g.name))
		}
	}
	a.Meta["pq_groups"] = listOrNone(pq)
	a.Meta["classical_groups"] = listOrNone(classical)
	a.Meta["cnsa2_kex"] = "no"
	for _, g := range pq {
		if classify.KeyExchange(g).CNSA == model.CNSA2 {
			a.Meta["cnsa2_kex"] = "yes"
		}
	}
	switch {
	case len(pq) > 0 && len(classical) > 0:
		a.Meta["pq_hybrid"] = "available-but-classical-still-accepted"
	case len(pq) > 0:
		a.Meta["pq_hybrid"] = "enforced"
	default:
		a.Meta["pq_hybrid"] = "no"
		if len(classical) == 0 {
			// The handshake worked but no single-group probe did: record the
			// classical exchange we know happened, group unknown.
			a.Findings = append(a.Findings, classicalKEX(""))
		}
	}

	return a
}

type kexGroup struct {
	id   tls.CurveID
	name string
}

// hybridGroups are the three PQ/T hybrids defined by RFC 10024, the spec NSA
// PP-26-4956 points TLS 1.3 servers to. Only SecP384r1MLKEM1024 is built from
// CNSA 2.0 parameters.
var hybridGroups = []kexGroup{
	{tls.X25519MLKEM768, "X25519MLKEM768"},
	{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
	{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"},
}

// classicalGroups are the widely deployed pre-quantum groups. P-384 and P-521
// are CNSA 1.0; X25519 and P-256 are in neither suite.
var classicalGroups = []kexGroup{
	{tls.X25519, "X25519"},
	{tls.CurveP256, "P-256"},
	{tls.CurveP384, "P-384"},
	{tls.CurveP521, "P-521"},
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ",")
}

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

// classicalKEX records a classical ECDHE group the server accepts. group is
// "X25519", "P-256"... or "" when we only know ECDHE happened.
func classicalKEX(group string) model.Finding {
	f := classify.KeyExchange("ECDHE " + group)
	f.Variant = group
	f.Detail = "Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum"
	if f.CNSA == model.CNSANone {
		f.Detail += "; weaker curve, NSA PP-26-4956 says remove it"
	}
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
