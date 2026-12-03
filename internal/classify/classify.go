// Package classify turns raw algorithm names and parameters (from TLS cipher
// suites, X.509 certificates and SSH KEXINIT lists) into structured findings
// with a quantum-readiness verdict and a CNSA suite mapping.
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
	case strings.Contains(a, "ML-DSA") || strings.Contains(a, "MLDSA") || strings.Contains(a, "DILITHIUM"):
		f := model.Finding{
			Algorithm: "ML-DSA", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe,
			CNSA:   model.CNSAUnknown,
			Detail: "NIST FIPS 204 lattice signature",
		}
		switch lvl := mldsaLevel(a); lvl {
		case 87:
			f.Variant, f.CNSA = "87", model.CNSA2
		case 44, 65:
			f.Variant, f.CNSA = strconv.Itoa(lvl), model.CNSANone
			f.Detail += "; CNSA 2.0 requires ML-DSA-87"
		}
		return f
	case strings.Contains(a, "SLH-DSA") || strings.Contains(a, "SPHINCS"):
		return model.Finding{
			Algorithm: "SLH-DSA", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe, CNSA: model.CNSANone,
			Detail: "NIST FIPS 205 hash-based signature; quantum-safe but not part of CNSA",
		}
	// Stateful hash-based signatures (NIST SP 800-208). NSA approves LMS and
	// XMSS for firmware and software signing; the multi-tree HSS and XMSS^MT
	// variants are not allowed (CNSA 2.0 FAQ). Check the multi-tree names first.
	case strings.Contains(a, "XMSSMT") || strings.Contains(a, "XMSS^MT") || strings.Contains(a, "XMSS-MT"):
		return model.Finding{
			Algorithm: "XMSS^MT", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe, CNSA: model.CNSANone,
			Detail: "Multi-tree hash-based signature; quantum-safe but not allowed in CNSA 2.0",
		}
	case strings.Contains(a, "HSS"):
		return model.Finding{
			Algorithm: "HSS", Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe, CNSA: model.CNSANone,
			Detail: "Multi-tree hash-based signature; quantum-safe but not allowed in CNSA 2.0",
		}
	case strings.Contains(a, "XMSS") || strings.Contains(a, "LMS"):
		name := "LMS"
		if strings.Contains(a, "XMSS") {
			name = "XMSS"
		}
		return model.Finding{
			Algorithm: name, Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumSafe, CNSA: model.CNSA2,
			Detail: "NIST SP 800-208 hash-based signature; CNSA 2.0 for firmware and software signing",
		}
	case strings.Contains(a, "RSA"):
		return model.Finding{
			Algorithm: "RSA", Variant: bits(keyBits), Primitive: "pke",
			Role: model.RoleSignature, Quantum: model.QuantumBroken,
			CNSA:   cnsaRSA(a, keyBits),
			Detail: "Integer factorisation, broken by Shor's algorithm",
		}
	case strings.Contains(a, "ECDSA") || strings.Contains(a, "ECC"):
		c := curve(keyBits)
		if c == "" {
			c = ecCurve(a)
		}
		lvl := cnsaCurve(c)
		if weakSigHash(a) {
			lvl = model.CNSANone
		}
		return model.Finding{
			Algorithm: "ECDSA", Variant: c, Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken, CNSA: lvl,
			Detail: "Elliptic-curve discrete log, broken by Shor's algorithm",
		}
	case strings.Contains(a, "ED25519") || strings.Contains(a, "ED448") || strings.Contains(a, "EDDSA"):
		return model.Finding{
			Algorithm: "EdDSA", Variant: edVariant(a), Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken, CNSA: model.CNSANone,
			Detail: "Edwards-curve discrete log, broken by Shor's algorithm",
		}
	case strings.Contains(a, "DSA") || strings.Contains(a, "SSH-DSS"):
		return model.Finding{
			Algorithm: "DSA", Variant: bits(keyBits), Primitive: "signature",
			Role: model.RoleSignature, Quantum: model.QuantumBroken, CNSA: model.CNSANone,
			Detail: "Discrete log, broken by Shor's algorithm",
		}
	default:
		return model.Finding{
			Algorithm: algo, Variant: bits(keyBits), Role: model.RoleSignature,
			Quantum: model.QuantumUnknown, CNSA: model.CNSAUnknown,
		}
	}
}

// cnsaRSA maps an RSA key or signature to its CNSA level. CNSA 1.0 needs a
// modulus of at least 3072 bits and SHA-384; CNSA 2.0 has no RSA at all.
func cnsaRSA(a string, keyBits int) model.CNSALevel {
	switch {
	case weakSigHash(a):
		return model.CNSANone
	case keyBits >= 3072:
		return model.CNSA1
	case keyBits > 0:
		return model.CNSANone
	}
	return model.CNSAUnknown
}

// KeyExchange classifies a key-exchange / KEM mechanism. These protect
// confidentiality, so a broken one is the prime harvest-now-decrypt-later risk.
func KeyExchange(name string) model.Finding {
	a := strings.ToUpper(name)
	switch {
	// Post-quantum mechanisms first: hybrids contain the classical names too.
	case strings.Contains(a, "SNTRUP"):
		return model.Finding{
			Algorithm: "sntrup761 (hybrid)", Variant: name, Primitive: "kem",
			Role: model.RoleKeyExchange, Quantum: model.QuantumSafe, CNSA: model.CNSANone,
			Detail: "Streamlined NTRU Prime hybrid; post-quantum, but not a NIST standard or a CNSA algorithm",
		}
	case strings.Contains(a, "MLKEM") || strings.Contains(a, "ML-KEM") || strings.Contains(a, "KYBER"):
		return mlkem(name, a)
	case strings.Contains(a, "ECDH") || ecCurve(a) != "":
		c := ecCurve(a)
		return model.Finding{
			Algorithm: "ECDH", Variant: name, Primitive: "key-agreement",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, CNSA: cnsaCurve(c),
			Detail: "Elliptic-curve Diffie-Hellman, broken by Shor's algorithm",
		}
	case strings.Contains(a, "DH") || strings.Contains(a, "DIFFIE"):
		lvl := model.CNSAUnknown
		if b := dhGroupBits(a); b >= 3072 && !weakSigHash(a) {
			lvl = model.CNSA1
		} else if b > 0 || weakSigHash(a) {
			lvl = model.CNSANone
		}
		return model.Finding{
			Algorithm: "DH", Variant: name, Primitive: "key-agreement",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, CNSA: lvl,
			Detail: "Finite-field Diffie-Hellman, broken by Shor's algorithm",
		}
	case strings.Contains(a, "RSA"):
		return model.Finding{
			Algorithm: "RSA", Primitive: "pke",
			Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, CNSA: model.CNSAUnknown,
			Detail: "RSA key transport, broken by Shor's algorithm",
		}
	default:
		return model.Finding{
			Algorithm: name, Role: model.RoleKeyExchange,
			Quantum: model.QuantumUnknown, CNSA: model.CNSAUnknown,
		}
	}
}

// mlkem classifies an ML-KEM mechanism, pure or hybrid. Only ML-KEM-1024 is a
// CNSA 2.0 parameter set. For hybrids, NSA counts only the constructions it
// has named: in TLS that is RFC 10024, whose one ML-KEM-1024 group is
// SecP384r1MLKEM1024 (ML-KEM-1024 with ECDH P-384). X25519MLKEM768 and
// SecP256r1MLKEM768 are quantum-safe but not CNSA 2.0.
func mlkem(name, a string) model.Finding {
	classical := ecCurve(a)
	f := model.Finding{
		Algorithm: "ML-KEM", Variant: name, Primitive: "kem",
		Role: model.RoleKeyExchange, Quantum: model.QuantumSafe, CNSA: model.CNSANone,
	}
	if classical != "" {
		f.Algorithm = "ML-KEM (hybrid)"
	}
	lvl := mlkemLevel(a)
	switch {
	case strings.Contains(a, "KYBER"):
		f.Detail = "Pre-standard Kyber hybrid; move to FIPS 203 ML-KEM"
	case lvl == 1024 && (classical == "" || classical == "P-384"):
		f.CNSA = model.CNSA2
		if classical == "" {
			f.Detail = "ML-KEM-1024 (FIPS 203), the CNSA 2.0 key establishment"
		} else {
			f.Detail = "Post-quantum hybrid: ML-KEM-1024 + ECDH P-384, the CNSA 2.0 hybrid in RFC 10024"
		}
	case lvl == 0:
		f.CNSA = model.CNSAUnknown
		f.Detail = "Post-quantum key exchange (ML-KEM parameter set not visible)"
	case classical == "":
		f.Detail = "ML-KEM-" + strconv.Itoa(lvl) + " key exchange; quantum-safe, but CNSA 2.0 requires ML-KEM-1024"
	case lvl != 1024:
		f.Detail = "Post-quantum hybrid (ML-KEM-" + strconv.Itoa(lvl) + " + " + classical +
			"); quantum-safe, but CNSA 2.0 requires ML-KEM-1024"
	default:
		f.Detail = "Post-quantum hybrid (ML-KEM-1024 + " + classical +
			"); quantum-safe, but the CNSA 2.0 hybrid pairs ML-KEM-1024 with P-384"
	}
	return f
}

// SymmetricCipher classifies a bulk encryption cipher. Symmetric crypto is only
// weakened (not broken) by Grover, and only when the security margin is thin.
// Names are matched separator-insensitively so "AES_128", "AES-128" and
// "AES128" are all understood.
func SymmetricCipher(name string) model.Finding {
	a := compact(name)
	q := model.QuantumSafe
	lvl := model.CNSANone
	detail := "Symmetric cipher; 256-bit-class key retains margin against Grover"
	switch {
	case strings.Contains(a, "AES256"):
		lvl = model.CNSA2
	case strings.Contains(a, "CHACHA20"):
		detail += "; not a CNSA algorithm (CNSA requires AES-256)"
	case strings.Contains(a, "AES128"):
		q = model.QuantumWeakened
		detail = "128-bit key drops to ~64-bit effective strength under Grover"
	case strings.Contains(a, "3DES") || strings.Contains(a, "DES") ||
		strings.Contains(a, "RC4") || strings.Contains(a, "NULL"):
		q = model.QuantumWeakened
		detail = "Legacy cipher, already below modern strength before quantum"
	default:
		q = model.QuantumUnknown
		lvl = model.CNSAUnknown
		detail = ""
	}
	return model.Finding{
		Algorithm: cipherName(a), Primitive: "ae", Role: model.RoleEncryption,
		Quantum: q, CNSA: lvl, Detail: detail,
	}
}

// compact upper-cases a name and strips separators, so cipher names from TLS
// suites, SSH lists and human input all normalise to the same token.
func compact(name string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToUpper(name))
}

// Hash classifies a hash function.
func Hash(name string) model.Finding {
	a := strings.ToUpper(name)
	q := model.QuantumSafe
	lvl := model.CNSANone
	detail := "Hash with sufficient output length"
	sha3, isSHA3 := sha3Size(a)
	switch {
	case isSHA3 && (sha3 == "384" || sha3 == "512"):
		lvl = model.CNSA2
		detail = "CNSA 2.0 allows SHA3-384/512 for internal hardware integrity only"
	case isSHA3:
		detail = "SHA-3 hash; not a CNSA general-purpose hash"
	case strings.Contains(a, "SHA512") || strings.Contains(a, "SHA-512") ||
		strings.Contains(a, "SHA384") || strings.Contains(a, "SHA-384"):
		lvl = model.CNSA2
	case strings.Contains(a, "SHA256") || strings.Contains(a, "SHA-256"):
		detail = "256-bit hash; ~128-bit collision margin under Grover, acceptable, but CNSA requires SHA-384+"
	case strings.Contains(a, "SHA1") || strings.Contains(a, "SHA-1") ||
		strings.Contains(a, "MD5"):
		q = model.QuantumWeakened
		detail = "Broken/deprecated hash, independent of quantum"
	default:
		q = model.QuantumUnknown
		lvl = model.CNSAUnknown
		detail = ""
	}
	return model.Finding{
		Algorithm: hashName(a), Primitive: "hash", Role: model.RoleHash,
		Quantum: q, CNSA: lvl, Detail: detail,
	}
}

// Identify routes an arbitrary algorithm name to the most appropriate
// classifier so the CLI can explain a single token on demand. It's a
// best-effort guess from the name alone (e.g. "RSA" is reported as a signature,
// its most common certificate role).
func Identify(token string) model.Finding {
	u := strings.ToUpper(token)
	switch {
	case containsAny(u, "MLKEM", "ML-KEM", "KYBER", "SNTRUP", "ECDH", "X25519",
		"X448", "CURVE25519", "DIFFIE", "ECDHE") || strings.HasPrefix(u, "DH-") || u == "DH":
		return KeyExchange(token)
	case containsAny(u, "AES", "CHACHA", "3DES", "RC4", "CAMELLIA") ||
		strings.Contains(u, "DES_"):
		return SymmetricCipher(token)
	// Signature names often carry a hash ("ECDSA-SHA384", "SLH-DSA-SHA2-128s"),
	// so route them before the hash branch. A trailing number after "SHA" is
	// the hash size, not the key size.
	case containsAny(u, "DSA", "RSA", "LMS", "XMSS", "HSS", "ED25519", "ED448", "DILITHIUM", "SPHINCS"):
		keyBits := trailingInt(token)
		if strings.Contains(u, "SHA") {
			keyBits = 0
		}
		return PublicKey(token, keyBits)
	case containsAny(u, "SHA", "MD5", "BLAKE"):
		return Hash(token)
	default:
		return PublicKey(token, trailingInt(token))
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// trailingInt pulls a trailing key size out of a token like "RSA-2048" or
// "RSA2048", returning 0 if there isn't one.
func trailingInt(token string) int {
	i := len(token)
	for i > 0 && token[i-1] >= '0' && token[i-1] <= '9' {
		i--
	}
	if i == len(token) {
		return 0
	}
	n, err := strconv.Atoi(token[i:])
	if err != nil {
		return 0
	}
	return n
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
	if n, ok := sha3Size(a); ok {
		if n != "" {
			return "SHA3-" + n
		}
		return "SHA3"
	}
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
