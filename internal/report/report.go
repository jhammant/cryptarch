// Package report renders a scored scan result as human-readable text and as
// SARIF for code-scanning dashboards.
package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jhammant/cryptarch/internal/model"
	"github.com/jhammant/cryptarch/internal/risk"
)

var severityOrder = []string{
	risk.SeverityCritical, risk.SeverityHigh, risk.SeverityMedium,
	risk.SeverityLow, risk.SeverityOK, risk.SeverityError,
}

// Text renders the full report. Assets are expected to be pre-scored and sorted
// worst-first by the risk package.
func Text(r model.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "cryptarch %s — cryptographic posture report\n", r.Version)
	fmt.Fprintf(&b, "scanned %d asset(s) at %s\n",
		len(r.Assets), r.Generated.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "data-confidentiality horizon: %d years (drives harvest-now-decrypt-later weighting)\n\n",
		r.DataLifetimeYears)

	counts := risk.Counts(&r)
	b.WriteString("Summary: ")
	parts := make([]string, 0, len(severityOrder))
	for _, s := range severityOrder {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "no assets")
	}
	b.WriteString(strings.Join(parts, "  ·  "))
	b.WriteString("\n")
	writeCNSASummary(&b, r)
	b.WriteString("\n")

	b.WriteString("Migration backlog (most urgent first)\n")
	b.WriteString(strings.Repeat("─", 60) + "\n")
	for _, a := range r.Assets {
		writeAsset(&b, a)
	}
	return b.String()
}

func writeAsset(b *strings.Builder, a model.Asset) {
	fmt.Fprintf(b, "[%-8s] %s  (%s, %s)\n", a.Severity, a.Target, a.Type, a.Exposure)

	for _, k := range metaKeys(a.Meta) {
		fmt.Fprintf(b, "    · %s: %s\n", k, a.Meta[k])
	}
	for _, e := range a.Errors {
		fmt.Fprintf(b, "    ! %s\n", e)
	}
	for _, f := range sortedFindings(a.Findings) {
		fmt.Fprintf(b, "    %s %-22s %-14s %-9s %s\n",
			marker(f.Quantum), f.Name(), "("+string(f.Role)+")", CNSATag(f.CNSA), f.Detail)
	}
	b.WriteString("\n")
}

// writeCNSASummary adds the CNSA lens from NSA advisory PP-26-4956: how many
// findings sit outside both suites (the advisory's first targets), how many
// are interim CNSA 1.0, and how many TLS endpoints already offer the CNSA 2.0
// hybrid key exchange.
func writeCNSASummary(b *strings.Builder, r model.Result) {
	counts := map[model.CNSALevel]int{}
	tlsTotal, tlsCNSA2 := 0, 0
	for _, a := range r.Assets {
		for _, f := range a.Findings {
			counts[f.CNSA]++
		}
		if a.Type == model.AssetTLSEndpoint && len(a.Findings) > 0 {
			tlsTotal++
			if a.Meta["cnsa2_kex"] == "yes" {
				tlsCNSA2++
			}
		}
	}
	fmt.Fprintf(b, "CNSA lens (NSA PP-26-4956): %d finding(s) in neither suite  ·  %d CNSA 1.0 only  ·  %d CNSA 2.0  ·  %d unknown\n",
		counts[model.CNSANone], counts[model.CNSA1], counts[model.CNSA2], counts[model.CNSAUnknown])
	if tlsTotal > 0 {
		fmt.Fprintf(b, "CNSA 2.0 key exchange (SecP384r1MLKEM1024) offered by %d of %d TLS endpoint(s)\n", tlsCNSA2, tlsTotal)
	}
}

// CNSATag renders a CNSA level as a short column label.
func CNSATag(l model.CNSALevel) string {
	switch l {
	case model.CNSA2:
		return "CNSA 2.0"
	case model.CNSA1:
		return "CNSA 1.0"
	case model.CNSANone:
		return "non-CNSA"
	case model.CNSAUnknown:
		return "CNSA ?"
	}
	return ""
}

// marker gives a quick at-a-glance symbol per quantum status.
func marker(q model.QuantumStatus) string {
	switch q {
	case model.QuantumBroken:
		return "✗"
	case model.QuantumWeakened:
		return "~"
	case model.QuantumSafe:
		return "✓"
	default:
		return "?"
	}
}

// sortedFindings shows broken items before weakened before safe.
func sortedFindings(in []model.Finding) []model.Finding {
	out := append([]model.Finding(nil), in...)
	rank := map[model.QuantumStatus]int{
		model.QuantumBroken: 0, model.QuantumUnknown: 1,
		model.QuantumWeakened: 2, model.QuantumSafe: 3,
	}
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Quantum] < rank[out[j].Quantum]
	})
	return out
}

func metaKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
