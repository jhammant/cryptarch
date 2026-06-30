// Package classify turns raw algorithm names and parameters (from TLS cipher
// suites, X.509 certificates and SSH KEXINIT lists) into structured findings
// with a quantum-readiness verdict.
package classify

import (
	"strconv"
	"strings"

	"github.com/jhammant/cryptarch/internal/model"
)

// PublicKey classifies an X.509 / SSH public-key algorithm used for signing or
// authentication. keyBits is the modulus size for RSA, the field size for
// EC curves, or 0 when not applicable.
func PublicKey(algo string, keyBits int) model.Finding {
	a := strings.ToUpper(algo)
	switch {
	// Post-quantum signatures first: "ML-DSA"/"SLH-DSA" both contain the
	// substring "DSA" and would otherwise match the classical DSA branch.
	case strings.Contains(a, "ML-DSA") || strings.Contains(a, "DILITHIUM"):
		return model.Finding{
			Algorithm: "ML-DSA", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe,
			Detail: "NIST FIPS 204 lattice signature",
		}
	case strings.Contains(a, "SLH-DSA") || strings.Contains(a, "SPHINCS"):
		return model.Finding{
			Algorithm: "SLH-DSA", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe,
			Detail: "NIST FIPS 205 hash-based signature",
		}
	case strings.Contains(a, "RSA"):
		return model.Finding{
			Algorithm: "RSA", Variant: bits(keyBits), Primitive: "pke",
			Role: model.RoleSignature, Quantum: model.QuantumBroken,
			Detail: "Integer factorisation, broken by Shor's algorithm",
		}
	case strings.Contains(a, "ECDSA") || strings.Contains(a, "ECC"):
		return model.Finding{
			Algorithm: "ECDSA", Variant: curve(keyBits), Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken,
			Detail: "Elliptic-curve discrete log, broken by Shor's algorithm",
		}
	case strings.Contains(a, "ED25519") || strings.Contains(a, "ED448") || strings.Contains(a, "EDDSA"):
		return model.Finding{
			Algorithm: "EdDSA", Variant: edVariant(a), Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken,
			Detail: "Edwards-curve discrete log, broken by Shor's algorithm",
		}
	case strings.Contains(a, "DSA"):
		return model.Finding{
			Algorithm: "DSA", Variant: bits(keyBits), Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken,
			Detail: "Discrete log, broken by Shor's algorithm",
		}
	default:
		return model.Finding{
			Algorithm: algo, Variant: bits(keyBits), Role: model.RoleSignature,
			Quantum: model.QuantumUnknown,
		}
	}
}

// KeyExchange classifies a key-exchange / KEM mechanism. These protect
// confidentiality, so a broken one is the prime harvest-now-decrypt-later risk.
func KeyExchange(name string) model.Finding {
	a := strings.ToUpper(name)
	switch {
	// Post-quantum hybrids first — they contain the classical names too.
	case strings.Contains(a, "MLKEM") || strings.Contains(a, "ML-KEM") ||
		strings.Contains(a, "KYBER") || strings.Contains(a, "SNTRUP"):
		return model.Finding{
			Algorithm: "ML-KEM (hybrid)", Variant: name, Primitive: "kem",
			Role: model.RoleKeyExchange, Quantum: model.QuantumSafe,
			Detail: "Post-quantum hybrid key exchange",
		}
	case strings.Contains(a, "ECDH") || strings.Contains(a, "X25519") ||
		strings.Contains(a, "X448") || strings.Contains(a, "CURVE25519"):
		return model.Finding{
			Algorithm: "ECDH", Variant: name, Primitive: "key-agreement",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken,
			Detail: "Elliptic-curve Diffie-Hellman, broken by Shor's algorithm",
		}
	case strings.Contains(a, "DH") || strings.Contains(a, "DIFFIE"):
		return model.Finding{
			Algorithm: "DH", Variant: name, Primitive: "key-agreement",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken,
			Detail: "Finite-field Diffie-Hellman, broken by Shor's algorithm",
		}
	case strings.Contains(a, "RSA"):
		return model.Finding{
			Algorithm: "RSA", Primitive: "pke",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken,
			Detail: "RSA key transport, broken by Shor's algorithm",
		}
	default:
		return model.Finding{
			Algorithm: name, Role: model.RoleKeyExchange, Quantum: model.QuantumUnknown,
		}
	}
}

// SymmetricCipher classifies a bulk encryption cipher. Symmetric crypto is only
// weakened (not broken) by Grover, and only when the security margin is thin.
func SymmetricCipher(name string) model.Finding {
	a := strings.ToUpper(name)
	q := model.QuantumSafe
	detail := "Symmetric cipher; 256-bit-class key retains margin against Grover"
	switch {
	case strings.Contains(a, "AES_256") || strings.Contains(a, "AES256") ||
		strings.Contains(a, "CHACHA20"):
		q = model.QuantumSafe
	case strings.Contains(a, "AES_128") || strings.Contains(a, "AES128"):
		q = model.QuantumWeakened
		detail = "128-bit key drops to ~64-bit effective strength under Grover"
	case strings.Contains(a, "3DES") || strings.Contains(a, "DES") ||
		strings.Contains(a, "RC4") || strings.Contains(a, "NULL"):
		q = model.QuantumWeakened
		detail = "Legacy cipher, already below modern strength before quantum"
	default:
		q = model.QuantumUnknown
		detail = ""
	}
	return model.Finding{
		Algorithm: cipherName(a), Primitive: "ae", Role: model.RoleEncryption,
		Quantum: q, Detail: detail,
	}
}

// Hash classifies a hash function.
func Hash(name string) model.Finding {
	a := strings.ToUpper(name)
	q := model.QuantumSafe
	detail := "Hash with sufficient output length"
	switch {
	case strings.Contains(a, "SHA512") || strings.Contains(a, "SHA-512") ||
		strings.Contains(a, "SHA384") || strings.Contains(a, "SHA-384"):
		q = model.QuantumSafe
	case strings.Contains(a, "SHA256") || strings.Contains(a, "SHA-256"):
		q = model.QuantumSafe
		detail = "256-bit hash; ~128-bit collision margin under Grover, acceptable"
	case strings.Contains(a, "SHA1") || strings.Contains(a, "SHA-1") ||
		strings.Contains(a, "MD5"):
		q = model.QuantumWeakened
		detail = "Broken/deprecated hash, independent of quantum"
	default:
		q = model.QuantumUnknown
		detail = ""
	}
	return model.Finding{
		Algorithm: hashName(a), Primitive: "hash", Role: model.RoleHash,
		Quantum: q, Detail: detail,
	}
}

func bits(b int) string {
	if b <= 0 {
		return ""
	}
	return strconv.Itoa(b)
}

// curve maps an EC field size to its common curve name.
func curve(bits int) string {
	switch bits {
	case 256:
		return "P-256"
	case 384:
		return "P-384"
	case 521:
		return "P-521"
	case 224:
		return "P-224"
	}
	if bits > 0 {
		return "P-" + strconv.Itoa(bits)
	}
	return ""
}

func edVariant(a string) string {
	if strings.Contains(a, "448") {
		return "Ed448"
	}
	return "Ed25519"
}

func cipherName(a string) string {
	switch {
	case strings.Contains(a, "CHACHA20"):
		return "ChaCha20-Poly1305"
	case strings.Contains(a, "AES_256") || strings.Contains(a, "AES256"):
		return "AES-256"
	case strings.Contains(a, "AES_128") || strings.Contains(a, "AES128"):
		return "AES-128"
	case strings.Contains(a, "3DES"):
		return "3DES"
	}
	return a
}

func hashName(a string) string {
	switch {
	case strings.Contains(a, "SHA512") || strings.Contains(a, "SHA-512"):
		return "SHA-512"
	case strings.Contains(a, "SHA384") || strings.Contains(a, "SHA-384"):
		return "SHA-384"
	case strings.Contains(a, "SHA256") || strings.Contains(a, "SHA-256"):
		return "SHA-256"
	case strings.Contains(a, "SHA1") || strings.Contains(a, "SHA-1"):
		return "SHA-1"
	case strings.Contains(a, "MD5"):
		return "MD5"
	}
	return a
}
