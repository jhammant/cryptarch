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
	b.WriteString("\n\n")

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
		fmt.Fprintf(b, "    %s %-22s %-12s %s\n",
			marker(f.Quantum), f.Name(), "("+string(f.Role)+")", f.Detail)
	}
	b.WriteString("\n")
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
