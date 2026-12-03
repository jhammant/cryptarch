package classify

import (
	"testing"

	"github.com/jhammant/cryptarch/internal/model"
)

func TestPublicKey(t *testing.T) {
	cases := []struct {
		algo     string
		bits     int
		wantAlgo string
		wantVar  string
		wantQ    model.QuantumStatus
		wantRole model.Role
	}{
		{"RSA", 2048, "RSA", "2048", model.QuantumBroken, model.RoleSignature},
		{"ECDSA", 256, "ECDSA", "P-256", model.QuantumBroken, model.RoleSignature},
		{"ECDSA", 384, "ECDSA", "P-384", model.QuantumBroken, model.RoleSignature},
		{"Ed25519", 256, "EdDSA", "Ed25519", model.QuantumBroken, model.RoleSignature},
		{"ML-DSA", 0, "ML-DSA", "", model.QuantumSafe, model.RoleSignature},
		{"SLH-DSA", 0, "SLH-DSA", "", model.QuantumSafe, model.RoleSignature},
		{"SHA256-RSA", 0, "RSA", "", model.QuantumBroken, model.RoleSignature},
		{"ECDSA-SHA256", 0, "ECDSA", "", model.QuantumBroken, model.RoleSignature},
	}
	for _, c := range cases {
		f := PublicKey(c.algo, c.bits)
		if f.Algorithm != c.wantAlgo || f.Variant != c.wantVar || f.Quantum != c.wantQ || f.Role != c.wantRole {
			t.Errorf("PublicKey(%q,%d) = %+v", c.algo, c.bits, f)
		}
	}
}

func TestKeyExchange(t *testing.T) {
	cases := []struct {
		name  string
		algo  string
		wantQ model.QuantumStatus
	}{
		{"X25519MLKEM768", "ML-KEM (hybrid)", model.QuantumSafe},
		{"mlkem768x25519-sha256", "ML-KEM (hybrid)", model.QuantumSafe},
		{"sntrup761x25519-sha512", "sntrup761 (hybrid)", model.QuantumSafe},
		{"ECDHE", "ECDH", model.QuantumBroken},
		{"curve25519-sha256", "ECDH", model.QuantumBroken},
		{"ecdh-sha2-nistp256", "ECDH", model.QuantumBroken},
		{"diffie-hellman-group14-sha256", "DH", model.QuantumBroken},
	}
	for _, c := range cases {
		f := KeyExchange(c.name)
		if f.Algorithm != c.algo || f.Quantum != c.wantQ || f.Role != model.RoleKeyExchange {
			t.Errorf("KeyExchange(%q) = %+v", c.name, f)
		}
	}
}

func TestSymmetricCipher(t *testing.T) {
	cases := []struct {
		name  string
		want  string
		wantQ model.QuantumStatus
	}{
		{"AES_256_GCM", "AES-256", model.QuantumSafe},
		{"AES_128_GCM", "AES-128", model.QuantumWeakened},
		{"chacha20-poly1305@openssh.com", "ChaCha20-Poly1305", model.QuantumSafe},
		{"3DES_EDE_CBC", "3DES", model.QuantumWeakened},
	}
	for _, c := range cases {
		f := SymmetricCipher(c.name)
		if f.Algorithm != c.want || f.Quantum != c.wantQ || f.Role != model.RoleEncryption {
			t.Errorf("SymmetricCipher(%q) = %+v", c.name, f)
		}
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		token    string
		wantAlgo string
		wantRole model.Role
		wantQ    model.QuantumStatus
	}{
		{"RSA-2048", "RSA", model.RoleSignature, model.QuantumBroken},
		{"X25519MLKEM768", "ML-KEM (hybrid)", model.RoleKeyExchange, model.QuantumSafe},
		{"ecdh-sha2-nistp256", "ECDH", model.RoleKeyExchange, model.QuantumBroken},
		{"AES-128", "AES-128", model.RoleEncryption, model.QuantumWeakened},
		{"SHA-1", "SHA-1", model.RoleHash, model.QuantumWeakened},
		{"ML-DSA", "ML-DSA", model.RoleSignature, model.QuantumSafe},
	}
	for _, c := range cases {
		f := Identify(c.token)
		if f.Algorithm != c.wantAlgo || f.Role != c.wantRole || f.Quantum != c.wantQ {
			t.Errorf("Identify(%q) = %+v", c.token, f)
		}
	}
}

func TestTrailingInt(t *testing.T) {
	cases := map[string]int{"RSA-2048": 2048, "RSA2048": 2048, "ECDSA": 0, "P-256": 256}
	for in, want := range cases {
		if got := trailingInt(in); got != want {
			t.Errorf("trailingInt(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestHash(t *testing.T) {
	cases := []struct {
		name  string
		want  string
		wantQ model.QuantumStatus
	}{
		{"SHA384", "SHA-384", model.QuantumSafe},
		{"SHA256", "SHA-256", model.QuantumSafe},
		{"SHA1", "SHA-1", model.QuantumWeakened},
		{"MD5", "MD5", model.QuantumWeakened},
	}
	for _, c := range cases {
		f := Hash(c.name)
		if f.Algorithm != c.want || f.Quantum != c.wantQ || f.Role != model.RoleHash {
			t.Errorf("Hash(%q) = %+v", c.name, f)
		}
	}
}
