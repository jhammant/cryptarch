package classify

import (
	"strings"
	"testing"

	"github.com/jhammant/cryptarch/internal/model"
)

// The CNSA tables come from NSA advisory PP-26-4956 (Dec 2026), Appendix
// Tables I and II, and the CNSA 2.0 FAQ PP-26-3194.

func TestKeyExchangeCNSA(t *testing.T) {
	cases := []struct {
		name     string
		wantAlgo string
		wantQ    model.QuantumStatus
		wantCNSA model.CNSALevel
	}{
		// RFC 10024 hybrids: only the ML-KEM-1024 + P-384 group is CNSA 2.0.
		{"X25519MLKEM768", "ML-KEM (hybrid)", model.QuantumSafe, model.CNSANone},
		{"SecP256r1MLKEM768", "ML-KEM (hybrid)", model.QuantumSafe, model.CNSANone},
		{"SecP384r1MLKEM1024", "ML-KEM (hybrid)", model.QuantumSafe, model.CNSA2},
		{"ML-KEM-1024", "ML-KEM", model.QuantumSafe, model.CNSA2},
		{"ML-KEM-768", "ML-KEM", model.QuantumSafe, model.CNSANone},
		// SSH names.
		{"mlkem768x25519-sha256", "ML-KEM (hybrid)", model.QuantumSafe, model.CNSANone},
		{"mlkem1024nistp384-sha384", "ML-KEM (hybrid)", model.QuantumSafe, model.CNSA2},
		{"sntrup761x25519-sha512", "sntrup761 (hybrid)", model.QuantumSafe, model.CNSANone},
		{"ecdh-sha2-nistp384", "ECDH", model.QuantumBroken, model.CNSA1},
		{"ecdh-sha2-nistp521", "ECDH", model.QuantumBroken, model.CNSA1},
		{"ecdh-sha2-nistp256", "ECDH", model.QuantumBroken, model.CNSANone},
		{"curve25519-sha256", "ECDH", model.QuantumBroken, model.CNSANone},
		{"diffie-hellman-group1-sha1", "DH", model.QuantumBroken, model.CNSANone},
		{"diffie-hellman-group14-sha256", "DH", model.QuantumBroken, model.CNSANone},
		{"diffie-hellman-group16-sha512", "DH", model.QuantumBroken, model.CNSA1},
		{"diffie-hellman-group-exchange-sha256", "DH", model.QuantumBroken, model.CNSANone},
		// Bare ECDHE: the curve is not visible, so the level is unknown.
		{"ECDHE", "ECDH", model.QuantumBroken, model.CNSAUnknown},
	}
	for _, c := range cases {
		// Act
		f := KeyExchange(c.name)

		// Assert
		if f.Algorithm != c.wantAlgo || f.Quantum != c.wantQ || f.CNSA != c.wantCNSA {
			t.Errorf("KeyExchange(%q) = algo %q quantum %s cnsa %s; want %q %s %s",
				c.name, f.Algorithm, f.Quantum, f.CNSA, c.wantAlgo, c.wantQ, c.wantCNSA)
		}
	}
}

func TestPublicKeyCNSA(t *testing.T) {
	cases := []struct {
		algo     string
		bits     int
		wantAlgo string
		wantVar  string
		wantQ    model.QuantumStatus
		wantCNSA model.CNSALevel
	}{
		{"RSA", 2048, "RSA", "2048", model.QuantumBroken, model.CNSANone},
		{"RSA", 3072, "RSA", "3072", model.QuantumBroken, model.CNSA1},
		{"RSA", 4096, "RSA", "4096", model.QuantumBroken, model.CNSA1},
		{"SHA256-RSA", 0, "RSA", "", model.QuantumBroken, model.CNSANone},
		{"SHA384-RSA", 0, "RSA", "", model.QuantumBroken, model.CNSAUnknown},
		{"ssh-rsa", 0, "RSA", "", model.QuantumBroken, model.CNSANone},
		{"ECDSA", 256, "ECDSA", "P-256", model.QuantumBroken, model.CNSANone},
		{"ECDSA", 384, "ECDSA", "P-384", model.QuantumBroken, model.CNSA1},
		{"ECDSA", 521, "ECDSA", "P-521", model.QuantumBroken, model.CNSA1},
		{"ecdsa-sha2-nistp384", 0, "ECDSA", "P-384", model.QuantumBroken, model.CNSA1},
		{"ECDSA-SHA256", 0, "ECDSA", "", model.QuantumBroken, model.CNSANone},
		{"ssh-ed25519", 0, "EdDSA", "Ed25519", model.QuantumBroken, model.CNSANone},
		{"ssh-dss", 0, "DSA", "", model.QuantumBroken, model.CNSANone},
		{"ML-DSA-87", 0, "ML-DSA", "87", model.QuantumSafe, model.CNSA2},
		{"ML-DSA-65", 0, "ML-DSA", "65", model.QuantumSafe, model.CNSANone},
		{"ML-DSA", 0, "ML-DSA", "", model.QuantumSafe, model.CNSAUnknown},
		{"SLH-DSA-SHA2-128s", 0, "SLH-DSA", "", model.QuantumSafe, model.CNSANone},
		// Stateful hash-based: LMS and XMSS are CNSA 2.0 for firmware and
		// software signing; the multi-tree variants are not allowed.
		{"LMS", 0, "LMS", "", model.QuantumSafe, model.CNSA2},
		{"XMSS", 0, "XMSS", "", model.QuantumSafe, model.CNSA2},
		{"HSS/LMS", 0, "HSS", "", model.QuantumSafe, model.CNSANone},
		{"XMSS^MT", 0, "XMSS^MT", "", model.QuantumSafe, model.CNSANone},
	}
	for _, c := range cases {
		// Act
		f := PublicKey(c.algo, c.bits)

		// Assert
		if f.Algorithm != c.wantAlgo || f.Variant != c.wantVar || f.Quantum != c.wantQ || f.CNSA != c.wantCNSA {
			t.Errorf("PublicKey(%q,%d) = %s/%q quantum %s cnsa %s; want %s/%q %s %s",
				c.algo, c.bits, f.Algorithm, f.Variant, f.Quantum, f.CNSA,
				c.wantAlgo, c.wantVar, c.wantQ, c.wantCNSA)
		}
	}
}

func TestSymmetricAndHashCNSA(t *testing.T) {
	cases := []struct {
		got      model.Finding
		wantName string
		wantCNSA model.CNSALevel
	}{
		{SymmetricCipher("AES_256_GCM"), "AES-256", model.CNSA2},
		{SymmetricCipher("aes256-ctr"), "AES-256", model.CNSA2},
		{SymmetricCipher("AES_128_GCM"), "AES-128", model.CNSANone},
		{SymmetricCipher("chacha20-poly1305@openssh.com"), "ChaCha20-Poly1305", model.CNSANone},
		{Hash("SHA384"), "SHA-384", model.CNSA2},
		{Hash("SHA-512"), "SHA-512", model.CNSA2},
		{Hash("SHA256"), "SHA-256", model.CNSANone},
		{Hash("SHA3-384"), "SHA3-384", model.CNSA2},
		{Hash("SHA3-256"), "SHA3-256", model.CNSANone},
		{Hash("SHA1"), "SHA-1", model.CNSANone},
	}
	for _, c := range cases {
		if c.got.Name() != c.wantName || c.got.CNSA != c.wantCNSA {
			t.Errorf("got %s cnsa %s, want %s cnsa %s", c.got.Name(), c.got.CNSA, c.wantName, c.wantCNSA)
		}
	}
}

// Regression: "SHA384" contains the substring "SHA3" and must not be read as
// SHA-3.
func TestSHA384IsNotSHA3(t *testing.T) {
	// Act
	f := Hash("SHA384")

	// Assert
	if f.Algorithm != "SHA-384" {
		t.Errorf("Hash(SHA384).Algorithm = %q, want SHA-384", f.Algorithm)
	}
}

func TestHybridDetailNamesTheGap(t *testing.T) {
	// Arrange / Act
	x := KeyExchange("X25519MLKEM768")
	cnsa := KeyExchange("SecP384r1MLKEM1024")

	// Assert: the detail explains why a quantum-safe hybrid is still not CNSA.
	if !strings.Contains(x.Detail, "ML-KEM-1024") {
		t.Errorf("X25519MLKEM768 detail should say CNSA needs ML-KEM-1024: %q", x.Detail)
	}
	if !strings.Contains(cnsa.Detail, "RFC 10024") {
		t.Errorf("SecP384r1MLKEM1024 detail should cite RFC 10024: %q", cnsa.Detail)
	}
}

func TestIdentifyRoutesCNSATokens(t *testing.T) {
	cases := []struct {
		token    string
		wantName string
		wantRole model.Role
		wantCNSA model.CNSALevel
	}{
		{"SecP384r1MLKEM1024", "ML-KEM (hybrid)-SecP384r1MLKEM1024", model.RoleKeyExchange, model.CNSA2},
		{"ML-DSA-87", "ML-DSA-87", model.RoleSignature, model.CNSA2},
		{"LMS", "LMS", model.RoleSignature, model.CNSA2},
		// The 384 is the hash, not the curve: the curve stays unknown.
		{"ECDSA-SHA384", "ECDSA", model.RoleSignature, model.CNSAUnknown},
		{"SLH-DSA-SHA2-128s", "SLH-DSA", model.RoleSignature, model.CNSANone},
		{"SHA3-512", "SHA3-512", model.RoleHash, model.CNSA2},
	}
	for _, c := range cases {
		// Act
		f := Identify(c.token)

		// Assert
		if f.Name() != c.wantName || f.Role != c.wantRole || f.CNSA != c.wantCNSA {
			t.Errorf("Identify(%q) = %s (%s, cnsa %s); want %s (%s, cnsa %s)",
				c.token, f.Name(), f.Role, f.CNSA, c.wantName, c.wantRole, c.wantCNSA)
		}
	}
}
