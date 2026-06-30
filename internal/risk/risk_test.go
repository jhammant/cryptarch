package risk

import (
	"testing"

	"github.com/jhammant/cryptarch/internal/model"
)

func brokenKEX() model.Finding {
	return model.Finding{Algorithm: "ECDH", Role: model.RoleKeyExchange, Quantum: model.QuantumBroken}
}
func brokenSig() model.Finding {
	return model.Finding{Algorithm: "RSA", Role: model.RoleSignature, Quantum: model.QuantumBroken}
}

// The defining behaviour: a broken key exchange (confidentiality, harvestable
// now) must outrank a broken signature (forgery, not retroactive).
func TestKeyExchangeOutranksSignature(t *testing.T) {
	kex := FindingScore(brokenKEX(), model.ExposureInternet, 10)
	sig := FindingScore(brokenSig(), model.ExposureInternet, 10)
	if kex <= sig {
		t.Errorf("broken KEX (%d) should outrank broken signature (%d)", kex, sig)
	}
}

func TestSafeScoresZero(t *testing.T) {
	safe := model.Finding{Algorithm: "ML-KEM", Role: model.RoleKeyExchange, Quantum: model.QuantumSafe}
	if s := FindingScore(safe, model.ExposureInternet, 10); s != 0 {
		t.Errorf("safe finding scored %d, want 0", s)
	}
}

func TestDataLifetimeAffectsConfidentialityOnly(t *testing.T) {
	long := FindingScore(brokenKEX(), model.ExposureInternet, 25)
	short := FindingScore(brokenKEX(), model.ExposureInternet, 1)
	if long <= short {
		t.Errorf("longer data lifetime should raise KEX risk: long=%d short=%d", long, short)
	}
	// Signatures are not subject to harvest-now-decrypt-later, so lifetime
	// must not move their score.
	if FindingScore(brokenSig(), model.ExposureInternet, 25) != FindingScore(brokenSig(), model.ExposureInternet, 1) {
		t.Error("data lifetime should not affect signature risk")
	}
}

func TestExposureRaisesRisk(t *testing.T) {
	if FindingScore(brokenKEX(), model.ExposureInternet, 10) <= FindingScore(brokenKEX(), model.ExposureInternal, 10) {
		t.Error("internet exposure should score higher than internal")
	}
}

func TestSeverityFor(t *testing.T) {
	cases := map[int]string{95: SeverityCritical, 70: SeverityHigh, 40: SeverityMedium, 5: SeverityLow, 0: SeverityOK}
	for score, want := range cases {
		if got := SeverityFor(score); got != want {
			t.Errorf("SeverityFor(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestErroredAssetIsError(t *testing.T) {
	a := model.Asset{Errors: []string{"dial failed"}}
	ScoreAsset(&a, 10)
	if a.Severity != SeverityError {
		t.Errorf("errored asset severity = %s, want ERROR", a.Severity)
	}
}

func TestScoreResultSortsWorstFirst(t *testing.T) {
	r := model.Result{
		DataLifetimeYears: 10,
		Assets: []model.Asset{
			{Target: "safe", Exposure: model.ExposureInternet, Findings: []model.Finding{
				{Algorithm: "ML-KEM", Role: model.RoleKeyExchange, Quantum: model.QuantumSafe},
			}},
			{Target: "broken", Exposure: model.ExposureInternet, Findings: []model.Finding{brokenKEX()}},
		},
	}
	ScoreResult(&r)
	if r.Assets[0].Target != "broken" {
		t.Errorf("worst asset should sort first, got %q", r.Assets[0].Target)
	}
}
