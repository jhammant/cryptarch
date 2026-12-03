package report

import (
	"encoding/json"
	"fmt"

	"github.com/jhammant/cryptarch/internal/model"
	"github.com/jhammant/cryptarch/internal/risk"
)

// SARIF renders findings as a SARIF 2.1.0 document so results show up in the
// GitHub code-scanning UI (and any other SARIF consumer).
func SARIF(r model.Result) ([]byte, error) {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           r.Tool,
			Version:        r.Version,
			InformationURI: "https://github.com/jhammant/cryptarch",
			Rules:          []sarifRule{},
		}},
		Results: []sarifResult{},
	}

	ruleIndex := map[string]int{}
	for _, a := range r.Assets {
		for _, f := range a.Findings {
			if f.Quantum == model.QuantumSafe {
				continue
			}
			ruleID := fmt.Sprintf("quantum-%s-%s", f.Quantum, f.Role)
			if _, ok := ruleIndex[ruleID]; !ok {
				ruleIndex[ruleID] = len(run.Tool.Driver.Rules)
				run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
					ID:               ruleID,
					Name:             ruleID,
					ShortDescription: sarifText{Text: fmt.Sprintf("%s %s under a quantum threat model", f.Role, f.Quantum)},
				})
			}
			score := risk.FindingScore(f, a.Exposure, r.DataLifetimeYears)
			run.Results = append(run.Results, sarifResult{
				RuleID: ruleID,
				Level:  sarifLevel(risk.SeverityFor(score)),
				Message: sarifText{Text: fmt.Sprintf("%s on %s — %s (score %d, %s)",
					f.Name(), a.Target, f.Detail, score, CNSATag(f.CNSA))},
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysical{
						ArtifactLocation: sarifArtifact{URI: a.Target},
					},
				}},
				Properties: sarifProps{CNSA: string(f.CNSA), LongLivedTrust: f.LongLivedTrust},
			})
		}
	}

	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(severity string) string {
	switch severity {
	case risk.SeverityCritical, risk.SeverityHigh:
		return "error"
	case risk.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	ShortDescription sarifText `json:"shortDescription"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties sarifProps      `json:"properties"`
}

// sarifProps carries the CNSA mapping alongside each result, so code-scanning
// dashboards can filter on it.
type sarifProps struct {
	CNSA           string `json:"cnsa,omitempty"`
	LongLivedTrust bool   `json:"longLivedTrust,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}
