package scan

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jhammant/cryptarch/internal/classify"
	"github.com/jhammant/cryptarch/internal/model"
)

// CertFile parses every certificate in a PEM or DER file and returns one asset
// per certificate found.
func CertFile(path string) []model.Asset {
	raw, err := os.ReadFile(path)
	if err != nil {
		return []model.Asset{{
			Type: model.AssetCertificate, Target: path,
			Exposure: model.ExposureUnknown,
			Errors:   []string{"read: " + err.Error()},
		}}
	}
	certs := parseCertificates(raw)
	if len(certs) == 0 {
		return []model.Asset{{
			Type: model.AssetCertificate, Target: path,
			Exposure: model.ExposureUnknown,
			Errors:   []string{"no certificates found in file"},
		}}
	}
	var assets []model.Asset
	for _, c := range certs {
		assets = append(assets, certAsset(path, c))
	}
	return assets
}

// CertDir walks a directory and scans every file that looks like a certificate.
func CertDir(dir string) []model.Asset {
	var assets []model.Asset
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".pem", ".crt", ".cer", ".der", ".cert":
			assets = append(assets, CertFile(path)...)
		}
		return nil
	})
	return assets
}

func certAsset(path string, c *x509.Certificate) model.Asset {
	a := model.Asset{
		Type:     model.AssetCertificate,
		Target:   path,
		Exposure: model.ExposureUnknown,
		Meta: map[string]string{
			"cert_subject":  c.Subject.CommonName,
			"cert_issuer":   c.Issuer.CommonName,
			"cert_expiry":   c.NotAfter.UTC().Format("2006-01-02"),
			"cert_is_ca":    boolStr(c.IsCA),
			"cert_sig_algo": c.SignatureAlgorithm.String(),
		},
	}
	// The certificate's own key (what it authenticates with).
	key := certPublicKey(c)
	if c.IsCA && key.CNSA == model.CNSANone {
		key.Detail += "; CA key below NSA's RSA-3072 / P-384 root baseline (PP-26-4956 step 3)"
	}
	a.Findings = append(a.Findings, markLongLived(key, c.NotAfter))
	// The signature the issuer used over this certificate.
	sig := classify.PublicKey(c.SignatureAlgorithm.String(), 0)
	sig.Detail = "Certificate issuer signature (" + c.SignatureAlgorithm.String() + ")"
	a.Findings = append(a.Findings, markLongLived(sig, c.NotAfter))
	return a
}

// markLongLived flags quantum-broken trust material that stays valid past the
// CNSA 2.0 mandate (31 Dec 2031). The risk package ranks these above ordinary
// signatures: NSA's Dec 2026 advisory calls out roots of trust and firmware
// signatures because they can't be swapped once fielded.
func markLongLived(f model.Finding, notAfter time.Time) model.Finding {
	if f.Quantum != model.QuantumBroken || !notAfter.After(classify.CNSA2Mandate) {
		return f
	}
	f.LongLivedTrust = true
	f.Detail += "; valid until " + notAfter.UTC().Format("2006-01-02") +
		", past the 31 Dec 2031 CNSA 2.0 mandate"
	return f
}

// parseCertificates handles both PEM bundles and raw DER.
func parseCertificates(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	rest := raw
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
	if !sawPEM {
		if cs, err := x509.ParseCertificates(raw); err == nil {
			out = append(out, cs...)
		}
	}
	return out
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
