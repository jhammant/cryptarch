package cbom

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
)

func sampleResult() model.Result {
	return model.Result{
		Tool:      "cryptarch",
		Version:   "0.1.0",
		Generated: time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC),
		Assets: []model.Asset{{
			Type:     model.AssetTLSEndpoint,
			Target:   "example.com:443",
			Exposure: model.ExposureInternet,
			Findings: []model.Finding{
				{Algorithm: "RSA", Variant: "2048", Primitive: "pke", Role: model.RoleSignature, Quantum: model.QuantumBroken},
				{Algorithm: "ML-KEM (hybrid)", Variant: "X25519MLKEM768", Primitive: "kem", Role: model.RoleKeyExchange, Quantum: model.QuantumSafe},
			},
		}},
	}
}

func TestBuildComponents(t *testing.T) {
	doc := Build(sampleResult())
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Errorf("header = %+v", doc.Metadata)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("want 2 components, got %d", len(doc.Components))
	}
	c := doc.Components[0]
	if c.Type != "cryptographic-asset" || c.CryptoProperties == nil {
		t.Errorf("component = %+v", c)
	}
	if c.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "2048" {
		t.Errorf("parameterSetIdentifier = %q", c.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
	}
}

func TestMarshalIsValidJSONWithExpectedFields(t *testing.T) {
	data, err := Marshal(sampleResult())
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if generic["bomFormat"] != "CycloneDX" {
		t.Errorf("bomFormat = %v", generic["bomFormat"])
	}
	serial, _ := generic["serialNumber"].(string)
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f-]{36}$`).MatchString(serial) {
		t.Errorf("serialNumber = %q", serial)
	}

	// Verify the cryptarch quantum-status property survives serialisation.
	raw, _ := json.Marshal(generic["components"])
	if !regexp.MustCompile(`cryptarch:quantumStatus`).Match(raw) {
		t.Error("missing cryptarch:quantumStatus property")
	}
}

func TestCdxPrimitiveMapping(t *testing.T) {
	if cdxPrimitive("key-agreement") != "keyagree" {
		t.Error("key-agreement should map to keyagree")
	}
	if cdxPrimitive("signature") != "signature" {
		t.Error("signature should pass through")
	}
	if cdxPrimitive("weird") != "other" {
		t.Error("unknown primitive should map to other")
	}
}

func TestComponentsCarryCNSAAndLongLivedTrust(t *testing.T) {
	// Arrange
	r := sampleResult()
	r.Assets[0].Findings[0].CNSA = model.CNSANone
	r.Assets[0].Findings[0].LongLivedTrust = true
	r.Assets[0].Findings[1].CNSA = model.CNSANone

	// Act
	doc := Build(r)

	// Assert
	props := map[string]string{}
	for _, p := range doc.Components[0].Properties {
		props[p.Name] = p.Value
	}
	if props["cryptarch:cnsa"] != "none" {
		t.Errorf("cryptarch:cnsa = %q, want none", props["cryptarch:cnsa"])
	}
	if props["cryptarch:longLivedTrust"] != "true" {
		t.Errorf("cryptarch:longLivedTrust = %q, want true", props["cryptarch:longLivedTrust"])
	}
	for _, p := range doc.Components[1].Properties {
		if p.Name == "cryptarch:longLivedTrust" {
			t.Error("longLivedTrust should be omitted when false")
		}
	}
}
