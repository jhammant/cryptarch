// Command cryptarch discovers the cryptography in use across your live estate
// (TLS endpoints, SSH services and X.509 certificates), classifies it against a
// quantum threat model, and emits a prioritised migration backlog plus a
// CycloneDX Cryptography Bill of Materials.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jhammant/cryptarch/internal/cbom"
	"github.com/jhammant/cryptarch/internal/model"
	"github.com/jhammant/cryptarch/internal/report"
	"github.com/jhammant/cryptarch/internal/risk"
	"github.com/jhammant/cryptarch/internal/scan"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "cryptarch %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		ssh          = fs.Bool("ssh", false, "scan targets as SSH endpoints (default port 22) instead of TLS")
		certs        = fs.String("certs", "", "path to a certificate file or directory to scan")
		dataLifetime = fs.Int("data-lifetime", 10, "years scanned data must stay confidential (harvest-now-decrypt-later weighting)")
		timeout      = fs.Duration("timeout", scan.DefaultTimeout, "per-target connection timeout")
		concurrency  = fs.Int("concurrency", 8, "number of targets to scan in parallel")
		cbomOut      = fs.String("cbom", "", "write a CycloneDX CBOM to this file")
		sarifOut     = fs.String("sarif", "", "write a SARIF report to this file")
		asJSON       = fs.Bool("json", false, "print the raw result as JSON instead of a text report")
		failOn       = fs.String("fail-on", "", "exit non-zero if any asset reaches this severity (low|medium|high|critical)")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: cryptarch scan [flags] <target>...")
		fmt.Fprintln(stderr, "  targets are host, host:port or URLs; use @file to read targets from a file")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targets, err := expandTargets(fs.Args())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(targets) == 0 && *certs == "" {
		fs.Usage()
		return 2
	}

	assets := scanTargets(targets, *ssh, *timeout, *concurrency)
	if *certs != "" {
		assets = append(assets, scanCerts(*certs)...)
	}

	result := model.Result{
		Tool:              "cryptarch",
		Version:           version,
		Generated:         time.Now(),
		Assets:            assets,
		DataLifetimeYears: *dataLifetime,
	}
	risk.ScoreResult(&result)

	if *cbomOut != "" {
		if err := writeFile(*cbomOut, func() ([]byte, error) { return cbom.Marshal(result) }); err != nil {
			fmt.Fprintf(stderr, "cbom: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "wrote CBOM to %s\n", *cbomOut)
	}
	if *sarifOut != "" {
		if err := writeFile(*sarifOut, func() ([]byte, error) { return report.SARIF(result) }); err != nil {
			fmt.Fprintf(stderr, "sarif: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "wrote SARIF to %s\n", *sarifOut)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
	} else {
		fmt.Fprint(stdout, report.Text(result))
	}

	if *failOn != "" && breaches(result, *failOn) {
		return 3
	}
	return 0
}

// scanTargets fans the work out across a bounded worker pool while preserving
// input order in the result.
func scanTargets(targets []string, ssh bool, timeout time.Duration, concurrency int) []model.Asset {
	if concurrency < 1 {
		concurrency = 1
	}
	out := make([]model.Asset, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ssh {
				out[i] = scan.SSH(t, timeout)
			} else {
				out[i] = scan.TLS(t, timeout)
			}
		}(i, t)
	}
	wg.Wait()
	return out
}

func scanCerts(path string) []model.Asset {
	info, err := os.Stat(path)
	if err != nil {
		return []model.Asset{{
			Type: model.AssetCertificate, Target: path,
			Exposure: model.ExposureUnknown, Errors: []string{err.Error()},
		}}
	}
	if info.IsDir() {
		return scan.CertDir(path)
	}
	return scan.CertFile(path)
}

// expandTargets turns args into a flat target list, reading @file arguments
// line by line.
func expandTargets(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "@") {
			out = append(out, a)
			continue
		}
		raw, err := os.ReadFile(strings.TrimPrefix(a, "@"))
		if err != nil {
			return nil, fmt.Errorf("read target file: %w", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
	}
	return out, nil
}

func writeFile(path string, gen func() ([]byte, error)) error {
	data, err := gen()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func breaches(r model.Result, threshold string) bool {
	want := severityRank(threshold)
	for _, a := range r.Assets {
		if severityRank(a.Severity) >= want {
			return true
		}
	}
	return false
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case risk.SeverityCritical:
		return 4
	case risk.SeverityHigh:
		return 3
	case risk.SeverityMedium:
		return 2
	case risk.SeverityLow:
		return 1
	default:
		return 0
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `cryptarch — map your cryptography before the quantum clock runs out

usage:
  cryptarch scan [flags] <target>...   scan TLS/SSH endpoints and certificates
  cryptarch version
  cryptarch help

examples:
  cryptarch scan example.com
  cryptarch scan --cbom estate.cbom.json example.com:443 internal.host:8443
  cryptarch scan --ssh git.example.com
  cryptarch scan --certs /etc/ssl/certs
  cryptarch scan @targets.txt --fail-on high

run 'cryptarch scan -h' for the full flag list.
`)
}
