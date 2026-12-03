// Package risk turns a flat inventory of cryptographic findings into a
// prioritised, harvest-now-decrypt-later-aware risk score.
//
// The core idea other inventory tools miss: not all quantum-broken crypto is
// equally urgent. A broken key exchange on an internet-facing endpoint leaks
// confidentiality that an adversary can record *today* and decrypt later. A
// broken signature only enables forgery once a quantum computer exists — bad,
// but not retroactive. We score accordingly, with one exception: trust anchors
// that stay valid past the CNSA 2.0 mandate are raised, because they can't be
// rotated in time.
package risk

import (
	"sort"

	"github.com/jhammant/cryptarch/internal/model"
)

// Severity buckets, most to least urgent.
const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityOK       = "OK"
	// SeverityError marks an asset we could not scan (no findings, only errors)
	// so it is never silently counted as healthy.
	SeverityError = "ERROR"
)

// FindingScore rates a single finding from 0 (safe) to 100 (worst), given the
// asset's exposure and how long data must stay confidential.
func FindingScore(f model.Finding, exposure model.Exposure, dataLifetimeYears int) int {
	base := 0
	switch f.Quantum {
	case model.QuantumBroken:
		// Confidentiality primitives are the harvest-now-decrypt-later targets.
		switch {
		case f.Role == model.RoleKeyExchange || f.Role == model.RoleEncryption:
			base = 85
		case f.LongLivedTrust:
			// A root of trust or signing key that outlives the CNSA 2.0
			// mandate. Forgery is still not retroactive, but NSA's Dec 2026
			// advisory (PP-26-4956) and press release single these out: they
			// are hard or impossible to swap once fielded, so they can't wait
			// for the quantum computer to arrive. Still ranks below a
			// harvestable key exchange.
			base = 75
		default:
			// Signatures/auth: forgery risk, not retroactive disclosure.
			base = 60
		}
	case model.QuantumWeakened:
		base = 35
	case model.QuantumSafe:
		return 0
	case model.QuantumUnknown:
		base = 20
	}

	// Internet-facing assets can be passively recorded by anyone, right now.
	switch exposure {
	case model.ExposureInternet:
		base += 10
	case model.ExposureInternal:
		base -= 5
	}

	// Harvest-now-decrypt-later only bites confidentiality. The longer the data
	// must stay secret, the more a recorded session matters.
	if base > 0 && (f.Role == model.RoleKeyExchange || f.Role == model.RoleEncryption) {
		switch {
		case dataLifetimeYears >= 10:
			base += 5
		case dataLifetimeYears <= 1:
			base -= 10
		}
	}

	return clamp(base)
}

// SeverityFor maps a numeric score to a bucket.
func SeverityFor(score int) string {
	switch {
	case score >= 90:
		return SeverityCritical
	case score >= 70:
		return SeverityHigh
	case score >= 40:
		return SeverityMedium
	case score >= 1:
		return SeverityLow
	default:
		return SeverityOK
	}
}

// ScoreAsset computes the worst finding score for an asset and records the
// severity on it. An asset is only as safe as its weakest link.
func ScoreAsset(a *model.Asset, dataLifetimeYears int) {
	if len(a.Findings) == 0 && len(a.Errors) > 0 {
		a.Score = 0
		a.Severity = SeverityError
		return
	}
	worst := 0
	for _, f := range a.Findings {
		if s := FindingScore(f, a.Exposure, dataLifetimeYears); s > worst {
			worst = s
		}
	}
	a.Score = worst
	a.Severity = SeverityFor(worst)
}

// ScoreResult scores every asset and sorts the result worst-first so the
// migration backlog reads top-down.
func ScoreResult(r *model.Result) {
	for i := range r.Assets {
		ScoreAsset(&r.Assets[i], r.DataLifetimeYears)
	}
	sort.SliceStable(r.Assets, func(i, j int) bool {
		return r.Assets[i].Score > r.Assets[j].Score
	})
}

// Counts summarises how many assets fall into each severity bucket.
func Counts(r *model.Result) map[string]int {
	out := map[string]int{}
	for _, a := range r.Assets {
		out[a.Severity]++
	}
	return out
}

func clamp(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}
