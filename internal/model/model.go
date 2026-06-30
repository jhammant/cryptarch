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

// Finding is a single cryptographic primitive discovered on an asset.
type Finding struct {
	Algorithm string        `json:"algorithm"`           // e.g. "RSA", "ECDSA", "ML-KEM"
	Variant   string        `json:"variant,omitempty"`   // e.g. "2048", "P-256", "X25519MLKEM768"
	Primitive string        `json:"primitive,omitempty"` // pke, kem, signature, ae, hash...
	Role      Role          `json:"role"`
	Quantum   QuantumStatus `json:"quantum"`
	Detail    string        `json:"detail,omitempty"`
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
