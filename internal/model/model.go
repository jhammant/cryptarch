// Package model holds the core data types shared across cryptarch: the
// cryptographic findings we discover and the assets that carry them.
package model

import "time"

// AssetType describes what kind of thing we scanned.
type AssetType string

const (
	AssetTLSEndpoint AssetType = "tls-endpoint"
	AssetSSHEndpoint AssetType = "ssh-endpoint"
	AssetCertificate AssetType = "certificate"
)

// Exposure is how reachable an asset is. Internet-facing assets are weighted
// higher because their traffic can be harvested today by anyone.
type Exposure string

const (
	ExposureInternet Exposure = "internet"
	ExposureInternal Exposure = "internal"
	ExposureUnknown  Exposure = "unknown"
)

// Role is what a piece of cryptography actually does. This matters a lot for
// quantum risk: key exchange and bulk encryption protect confidentiality, so
// they are exposed to "harvest now, decrypt later". Signatures protect
// integrity/authenticity — a future quantum computer can forge new signatures,
// but it cannot retroactively break a handshake that already happened.
type Role string

const (
	RoleKeyExchange Role = "key-exchange"
	RoleEncryption  Role = "encryption"
	RoleSignature   Role = "signature"
	RoleHash        Role = "hash"
	RoleUnknown     Role = "unknown"
)

// QuantumStatus classifies how a primitive holds up against a
// cryptographically relevant quantum computer.
type QuantumStatus string

const (
	// Broken: defeated by Shor's algorithm (all classical public-key crypto:
	// RSA, DH, ECDH, ECDSA, EdDSA, DSA).
	QuantumBroken QuantumStatus = "broken"
	// Weakened: only halved by Grover's algorithm (symmetric ciphers and
	// hashes with an insufficient security margin, e.g. AES-128, SHA-1).
	QuantumWeakened QuantumStatus = "weakened"
	// Safe: a NIST PQC primitive, or symmetric/hash strength that keeps a
	// 128-bit-plus margin even against Grover (AES-256, SHA-384+).
	QuantumSafe    QuantumStatus = "safe"
	QuantumUnknown QuantumStatus = "unknown"
)

// CNSALevel records which NSA Commercial National Security Algorithm suite, if
// any, approves a primitive with the parameters we observed. It is a second
// axis next to QuantumStatus: X25519MLKEM768 is quantum-safe but not CNSA 2.0
// (ML-KEM-768), and ECDH P-384 is CNSA 1.0 but quantum-broken.
//
// Source: NSA Cybersecurity Advisory PP-26-4956 "Immediate Actions to Push
// Toward Post-Quantum" (Dec 2026), Appendix Tables I and II, and the CNSA 2.0
// FAQ PP-26-3194 (Oct 2026).
type CNSALevel string

const (
	// CNSA2: approved in CNSA 2.0 (and so also acceptable today).
	CNSA2 CNSALevel = "2.0"
	// CNSA1: approved only in CNSA 1.0, the interim classical suite. Still
	// quantum-broken where it is public-key crypto.
	CNSA1 CNSALevel = "1.0"
	// CNSANone: in neither suite. NSA PP-26-4956 step 1 lists these as the
	// first things to find (e.g. DSA, curves other than P-384/P-521, EdDSA,
	// deprecated DH groups).
	CNSANone CNSALevel = "none"
	// CNSAUnknown: we could not tell from what was observed (for example an
	// RSA signature whose issuer key size is not visible).
	CNSAUnknown CNSALevel = "unknown"
)

// Meets reports whether level l satisfies the required level. Unknown never
// satisfies a requirement: a compliance gate must not pass on a guess.
func (l CNSALevel) Meets(required CNSALevel) bool {
	switch required {
	case CNSA2:
		return l == CNSA2
	case CNSA1:
		return l == CNSA1 || l == CNSA2
	}
	return true
}

// Finding is a single cryptographic primitive discovered on an asset.
type Finding struct {
	Algorithm string        `json:"algorithm"`           // e.g. "RSA", "ECDSA", "ML-KEM"
	Variant   string        `json:"variant,omitempty"`   // e.g. "2048", "P-256", "X25519MLKEM768"
	Primitive string        `json:"primitive,omitempty"` // pke, kem, signature, ae, hash...
	Role      Role          `json:"role"`
	Quantum   QuantumStatus `json:"quantum"`
	CNSA      CNSALevel     `json:"cnsa,omitempty"`
	Detail    string        `json:"detail,omitempty"`

	// LongLivedTrust marks a signature or key that anchors trust (a CA, a
	// certificate chain, firmware validation) and stays valid past the CNSA 2.0
	// mandate date. NSA's Dec 2026 advisory singles these out: they are hard
	// to replace in the field, so "forgery only matters later" stops being a
	// reason to leave them for last.
	LongLivedTrust bool `json:"longLivedTrust,omitempty"`
}

// Name renders a finding as a single human-readable token.
func (f Finding) Name() string {
	if f.Variant == "" {
		return f.Algorithm
	}
	return f.Algorithm + "-" + f.Variant
}

// Asset is one scanned target and everything we learned about it.
type Asset struct {
	Type     AssetType         `json:"type"`
	Target   string            `json:"target"` // host:port or file path
	Exposure Exposure          `json:"exposure"`
	Findings []Finding         `json:"findings,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"` // version, banner, subject, expiry...
	Errors   []string          `json:"errors,omitempty"`

	// Filled in by the risk package.
	Score    int    `json:"score"`
	Severity string `json:"severity"`
}

// Result is the full output of a scan run.
type Result struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Assets    []Asset   `json:"assets"`

	// DataLifetimeYears is how long the operator needs harvested data to stay
	// confidential. It drives the harvest-now-decrypt-later weighting.
	DataLifetimeYears int `json:"dataLifetimeYears"`
}
