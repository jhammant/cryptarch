package classify

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
)

// CNSA mapping.
//
// The tables follow NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions
// to Push Toward Post-Quantum" (December 2026), Appendix Tables I (CNSA 2.0)
// and II (CNSA 1.0), plus the CNSA 2.0 FAQ PP-26-3194 (October 2026):
//
//	CNSA 2.0  AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512, LMS and XMSS (firmware
//	          and software signing only), SHA3-384/512 (internal hardware only)
//	CNSA 1.0  AES-256, ECDH/ECDSA P-384, SHA-384, DH/RSA with a modulus of at
//	          least 3072 bits
//
// The advisory's inventory step also names P-521 alongside P-384 as acceptable
// curves for ECDH and ECDSA, so P-521 maps to CNSA 1.0 here. Anything else
// (P-256, X25519, EdDSA, DSA, RSA-2048, SHA-256, AES-128, ChaCha20, ML-KEM-768,
// SLH-DSA, HSS, XMSS^MT) is in neither suite.

// CNSA2Mandate is the date by which CNSS Policy 15 mandates CNSA 2.0 for
// National Security Systems ("By December 31, 2031, CNSA 2.0 algorithms are
// mandated for use", CNSA 2.0 FAQ PP-26-3194). Executive Order 14412 sets the
// same end-2031 date for full quantum resistance, signatures included, in
// federal civilian systems. Quantum-vulnerable trust material still valid
// after it will be in service when it is no longer allowed.
var CNSA2Mandate = time.Date(2031, time.December, 31, 23, 59, 59, 0, time.UTC)

var (
	mlkemParam = regexp.MustCompile(`(?:MLKEM|ML-KEM|KYBER)-?(512|768|1024)`)
	mldsaParam = regexp.MustCompile(`(?:ML-?DSA|DILITHIUM)-?(44|65|87|2|3|5)\b`)
	dhGroup    = regexp.MustCompile(`GROUP(\d+)`)
	// sha3Name matches SHA-3 names ("SHA3-384", "SHA3_256", "SHA-3") without
	// mistaking SHA-384 ("SHA384") for SHA-3.
	sha3Name = regexp.MustCompile(`SHA-?3(?:[-_]?(224|256|384|512))?(?:$|[^0-9])`)
)

// sha3Size returns ok=true for a SHA-3 name and its output size ("" if none
// was given).
func sha3Size(a string) (size string, ok bool) {
	m := sha3Name.FindStringSubmatch(strings.ToUpper(a))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// ecCurve returns the NIST/Edwards curve named in an algorithm string
// ("P-384", "X25519"...), or "" if none is recognisable.
func ecCurve(a string) string {
	c := compact(a)
	switch {
	case strings.Contains(c, "X25519") || strings.Contains(c, "CURVE25519"):
		return "X25519"
	case strings.Contains(c, "X448"):
		return "X448"
	case strings.Contains(c, "P256") || strings.Contains(c, "SECP256R1") || strings.Contains(c, "PRIME256V1"):
		return "P-256"
	case strings.Contains(c, "P384") || strings.Contains(c, "SECP384R1"):
		return "P-384"
	case strings.Contains(c, "P521") || strings.Contains(c, "SECP521R1"):
		return "P-521"
	}
	return ""
}

// cnsaCurve maps an elliptic curve to its CNSA level.
func cnsaCurve(curve string) model.CNSALevel {
	switch curve {
	case "P-384", "P-521":
		return model.CNSA1
	case "":
		return model.CNSAUnknown
	}
	return model.CNSANone
}

// weakSigHash reports whether a signature-algorithm name carries a hash that
// neither CNSA suite allows (CNSA 1.0 and 2.0 both require SHA-384 or better).
func weakSigHash(a string) bool {
	c := compact(a)
	if c == "SSHRSA" || c == "SSHDSS" { // SSH's legacy names sign with SHA-1
		return true
	}
	return containsAny(c, "MD5", "SHA1", "SHA224", "SHA256", "SHA2256")
}

// mlkemLevel returns the ML-KEM parameter set (512/768/1024) named in a
// key-exchange string, or 0.
func mlkemLevel(a string) int {
	m := mlkemParam.FindStringSubmatch(strings.ToUpper(a))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// mldsaLevel returns the ML-DSA parameter set (44/65/87) named in a signature
// string, or 0. The round-3 Dilithium2/3/5 names map to 44/65/87.
func mldsaLevel(a string) int {
	m := mldsaParam.FindStringSubmatch(strings.ToUpper(a))
	if m == nil {
		return 0
	}
	switch m[1] {
	case "2", "44":
		return 44
	case "3", "65":
		return 65
	case "5", "87":
		return 87
	}
	return 0
}

// dhGroupBits maps an SSH/IKE MODP group number to its modulus size.
func dhGroupBits(a string) int {
	m := dhGroup.FindStringSubmatch(strings.ToUpper(a))
	if m == nil {
		return 0
	}
	switch m[1] {
	case "1":
		return 768
	case "2":
		return 1024
	case "5":
		return 1536
	case "14":
		return 2048
	case "15":
		return 3072
	case "16":
		return 4096
	case "17":
		return 6144
	case "18":
		return 8192
	}
	return 0
}
