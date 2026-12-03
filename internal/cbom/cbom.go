// Package cbom renders a scan result as a CycloneDX 1.6 Cryptography Bill of
// Materials. Emitting the standard format (rather than a bespoke one) means the
// output drops straight into existing supply-chain tooling and merges with
// CBOMs from source-code scanners like CBOMkit.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"

	"github.com/jhammant/cryptarch/internal/model"
)

// SpecVersion is the CycloneDX schema version we target.
const SpecVersion = "1.6"

type Document struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     Tools  `json:"tools"`
}

type Tools struct {
	Components []ToolComponent `json:"components"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type             string            `json:"type"`
	Name             string            `json:"name"`
	BOMRef           string            `json:"bom-ref"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
}

type AlgorithmProperties struct {
	Primitive              string `json:"primitive,omitempty"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Build assembles a CycloneDX document from a scan result.
func Build(r model.Result) Document {
	doc := Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  SpecVersion,
		SerialNumber: "urn:uuid:" + uuidV4(),
		Version:      1,
		Metadata: Metadata{
			Timestamp: r.Generated.UTC().Format("2006-01-02T15:04:05Z"),
			Tools: Tools{Components: []ToolComponent{
				{Type: "application", Name: r.Tool, Version: r.Version},
			}},
		},
	}
	for _, a := range r.Assets {
		for i, f := range a.Findings {
			doc.Components = append(doc.Components, component(a, f, i))
		}
	}
	return doc
}

// Marshal builds and serialises a result as indented CBOM JSON.
func Marshal(r model.Result) ([]byte, error) {
	return json.MarshalIndent(Build(r), "", "  ")
}

func component(a model.Asset, f model.Finding, idx int) Component {
	return Component{
		Type:   "cryptographic-asset",
		Name:   f.Name(),
		BOMRef: fmt.Sprintf("%s#%s#%d", a.Target, f.Name(), idx),
		CryptoProperties: &CryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &AlgorithmProperties{
				Primitive:              cdxPrimitive(f.Primitive),
				ParameterSetIdentifier: f.Variant,
			},
		},
		Properties: properties(a, f),
	}
}

func properties(a model.Asset, f model.Finding) []Property {
	props := []Property{
		{Name: "cryptarch:target", Value: a.Target},
		{Name: "cryptarch:assetType", Value: string(a.Type)},
		{Name: "cryptarch:role", Value: string(f.Role)},
		{Name: "cryptarch:quantumStatus", Value: string(f.Quantum)},
	}
	if f.CNSA != "" {
		// CNSA suite that approves this primitive: 2.0, 1.0, none or unknown
		// (NSA advisory PP-26-4956, Appendix Tables I and II).
		props = append(props, Property{Name: "cryptarch:cnsa", Value: string(f.CNSA)})
	}
	if f.LongLivedTrust {
		props = append(props, Property{Name: "cryptarch:longLivedTrust", Value: "true"})
	}
	return append(props,
		Property{Name: "cryptarch:exposure", Value: string(a.Exposure)},
		Property{Name: "cryptarch:detail", Value: f.Detail},
	)
}

// cdxPrimitive maps our primitive names to the CycloneDX cryptoPrimitive enum.
func cdxPrimitive(p string) string {
	switch p {
	case "key-agreement":
		return "keyagree"
	case "pke", "signature", "kem", "ae", "hash":
		return p
	case "":
		return ""
	default:
		return "other"
	}
}

// uuidV4 returns a random RFC 4122 version-4 UUID string.
func uuidV4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
