package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
	"github.com/jhammant/cryptarch/internal/risk"
)

func scoredResult() model.Result {
	r := model.Result{
		Tool: "cryptarch", Version: "0.1.0",
		Generated: time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC), DataLifetimeYears: 10,
		Assets: []model.Asset{
			{
				Type: model.AssetTLSEndpoint, Target: "example.com:443", Exposure: model.ExposureInternet,
				Meta: map[string]string{"tls_version": "TLS 1.3"},
				Findings: []model.Finding{
					{Algorithm: "ECDH", Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, Detail: "broken kex"},
				},
			},
			{
				Type: model.AssetTLSEndpoint, Target: "safe.example:443", Exposure: model.ExposureInternet,
				Findings: []model.Finding{
					{Algorithm: "ML-KEM", Role: model.RoleKeyExchange, Quantum: model.QuantumSafe},
				},
			},
		},
	}
	risk.ScoreResult(&r)
	return r
}

func TestTextReport(t *testing.T) {
	out := Text(scoredResult())
	for _, want := range []string{"CRITICAL", "example.com:443", "Migration backlog", "tls_version", "ECDH"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q\n%s", want, out)
		}
	}
}

func TestSARIFValid(t *testing.T) {
	data, err := SARIF(scoredResult())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []any  `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				Level  string `json:"level"`
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected SARIF shape: %+v", doc)
	}
	// One broken finding -> one error-level result; the safe finding is skipped.
	if len(doc.Runs[0].Results) != 1 {
		t.Fatalf("want 1 result, got %d", len(doc.Runs[0].Results))
	}
	if doc.Runs[0].Results[0].Level != "error" {
		t.Errorf("level = %q, want error", doc.Runs[0].Results[0].Level)
	}
}

func cnsaResult() model.Result {
	r := model.Result{
		Tool: "cryptarch", Version: "0.2.0",
		Generated: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), DataLifetimeYears: 10,
		Assets: []model.Asset{
			{
				Type: model.AssetTLSEndpoint, Target: "cnsa.example:443", Exposure: model.ExposureInternet,
				Meta: map[string]string{"cnsa2_kex": "yes"},
				Findings: []model.Finding{
					{Algorithm: "ML-KEM (hybrid)", Variant: "SecP384r1MLKEM1024", Role: model.RoleKeyExchange, Quantum: model.QuantumSafe, CNSA: model.CNSA2},
					{Algorithm: "ECDH", Variant: "P-384", Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, CNSA: model.CNSA1},
				},
			},
			{
				Type: model.AssetTLSEndpoint, Target: "legacy.example:443", Exposure: model.ExposureInternet,
				Meta: map[string]string{"cnsa2_kex": "no"},
				Findings: []model.Finding{
					{Algorithm: "ECDH", Variant: "X25519", Role: model.RoleKeyExchange, Quantum: model.QuantumBroken, CNSA: model.CNSANone},
				},
			},
		},
	}
	risk.ScoreResult(&r)
	return r
}

func TestTextReportShowsCNSALens(t *testing.T) {
	// Act
	out := Text(cnsaResult())

	// Assert
	for _, want := range []string{
		"CNSA lens (NSA PP-26-4956): 1 finding(s) in neither suite  ·  1 CNSA 1.0 only  ·  1 CNSA 2.0",
		"CNSA 2.0 key exchange (SecP384r1MLKEM1024) offered by 1 of 2 TLS endpoint(s)",
		"non-CNSA", "CNSA 1.0", "CNSA 2.0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q\n%s", want, out)
		}
	}
}

func TestSARIFCarriesCNSA(t *testing.T) {
	// Act
	data, err := SARIF(cnsaResult())

	// Assert
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties struct {
					CNSA string `json:"cnsa"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range doc.Runs[0].Results {
		got[r.Properties.CNSA] = true
	}
	if !got["1.0"] || !got["none"] {
		t.Errorf("SARIF results should carry cnsa 1.0 and none, got %v", got)
	}
}
