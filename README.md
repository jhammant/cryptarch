# cryptarch

Map the cryptography running across your estate before the quantum clock runs out.

`cryptarch` connects to your live TLS endpoints, SSH services and certificate
stores, works out which algorithms they actually negotiate, and tells you what to
fix first. It writes a standards-compliant [CycloneDX](https://cyclonedx.org/capabilities/cbom/)
Cryptography Bill of Materials (CBOM) and a SARIF report on the way out.

It is a single static Go binary with **no third-party dependencies**.

```text
[CRITICAL] cloudflare.com:443  (tls-endpoint, internet)
    · cipher_suite: TLS_AES_128_GCM_SHA256
    · pq_hybrid: available-but-classical-still-accepted
    · tls_version: TLS 1.3
    ✗ ECDSA-P-256            (signature)    Elliptic-curve discrete log, broken by Shor's algorithm
    ✗ ECDH                   (key-exchange) Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum
    ~ AES-128                (encryption)   128-bit key drops to ~64-bit effective strength under Grover
    ✓ ML-KEM (hybrid)-X25519MLKEM768 (key-exchange) Post-quantum hybrid key exchange
```

## Why another crypto scanner

NIST finalised the post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) in 2024 and
the migration deadlines are now on the calendar. The blocker every team hits
first is the boring one: **nobody knows where they actually use crypto.** Source
scanners like [CBOMkit](https://github.com/cbomkit/cbomkit) read your code, which
is necessary but not sufficient — they can't tell you what your load balancer
*negotiates* on the wire, what your SSH bastions offer, or what's sitting in a
certificate that nobody owns.

cryptarch fills two gaps those tools leave open:

1. **Live discovery, not just source.** It talks to running services and reads
   real certificates, so the inventory reflects what's deployed, not what's in a
   repo.
2. **A risk model that reflects the actual threat.** Most tools hand you a flat
   list. cryptarch ranks it, and the ranking encodes the one nuance that matters
   most:

   > Harvest-now-decrypt-later only applies to **confidentiality**. A broken key
   > exchange leaks data an attacker can record *today* and decrypt once a
   > quantum computer exists. A broken signature only enables forgery *after*
   > that computer arrives — serious, but not retroactive.

   So a quantum-broken key exchange on an internet-facing host outranks a
   quantum-broken signature on the same host. Long data-confidentiality horizons
   push key-exchange findings up; they leave signatures untouched.

It emits the standard CBOM format rather than a bespoke one, so its output merges
cleanly with whatever your source scanners already produce.

## Install

```bash
go install github.com/jhammant/cryptarch/cmd/cryptarch@latest
```

Or build from source:

```bash
git clone https://github.com/jhammant/cryptarch
cd cryptarch
go build -o cryptarch ./cmd/cryptarch
```

## Usage

```bash
# A single endpoint
cryptarch scan example.com

# A list of endpoints, write a CBOM and a SARIF report
cryptarch scan --cbom estate.cbom.json --sarif estate.sarif.json \
  app.example.com lb.example.com:8443 10.0.4.12:443

# SSH services
cryptarch scan --ssh bastion.example.com git.example.com

# Every certificate in a directory
cryptarch scan --certs /etc/ssl/certs

# Read targets from a file, fail CI if anything is HIGH or worse
cryptarch scan @targets.txt --fail-on high
```

### Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--ssh` | off | Scan targets as SSH endpoints (default port 22) instead of TLS |
| `--certs PATH` | — | Scan a certificate file or a directory of them |
| `--data-lifetime N` | 10 | Years scanned data must stay confidential (drives HNDL weighting) |
| `--timeout DUR` | 8s | Per-target connection timeout |
| `--concurrency N` | 8 | Targets scanned in parallel |
| `--cbom FILE` | — | Write a CycloneDX 1.6 CBOM |
| `--sarif FILE` | — | Write a SARIF 2.1.0 report (for the GitHub Security tab) |
| `--json` | off | Print the raw result as JSON |
| `--fail-on SEV` | — | Exit non-zero if any asset reaches `low`/`medium`/`high`/`critical` |

## What it detects

- **TLS** — negotiated version and cipher suite; leaf-certificate public key and
  signature algorithm; whether classical ECDHE is still accepted; whether the
  endpoint supports the `X25519MLKEM768` post-quantum hybrid.
- **SSH** — offered key-exchange, host-key and cipher algorithms, parsed straight
  from the server's `KEXINIT` (including OpenSSH PQ hybrids like
  `sntrup761x25519` and `mlkem768x25519`).
- **X.509** — public key and issuer signature algorithm from PEM or DER files.

Classical public-key crypto (RSA, DH, ECDH, ECDSA, EdDSA, DSA) is flagged as
**broken**; thin-margin symmetric/hash primitives (AES-128, SHA-1, 3DES) as
**weakened**; NIST PQC and 256-bit-class symmetric as **safe**.

## How it decides what's vulnerable

The reasoning is built into the tool, not buried in docs. `cryptarch explain`
prints the full methodology, and `cryptarch explain <algorithm>` gives the
verdict for a single name and *why*:

```text
$ cryptarch explain RSA-2048
RSA-2048
  classified as:  RSA-2048
  used for:       signature
  primitive:      pke
  quantum status: BROKEN
  why:            Integer factorisation, broken by Shor's algorithm
```

In short: **Shor's algorithm** breaks all classical public-key crypto (RSA, DH,
ECDH, ECDSA, EdDSA, DSA) outright, so those are *broken*. **Grover's algorithm**
only halves symmetric strength, so AES-256/ChaCha20/SHA-384+ stay *safe* while
AES-128/SHA-1/3DES are *weakened*. NIST PQC (ML-KEM, ML-DSA, SLH-DSA) and their
hybrids are *safe*. Every finding in a scan carries its own one-line reasoning,
so you never have to take the verdict on faith.

## Output formats

- **Text** — a prioritised migration backlog, worst first.
- **CBOM** — CycloneDX 1.6 with one `cryptographic-asset` component per finding.
- **SARIF** — 2.1.0, so findings surface in GitHub code scanning.

## Status & roadmap

v0.1 is the live-discovery wedge. Planned next:

- A store that keeps CBOMs over time, with a migration burndown view.
- `cryptarch check --policy policy.yaml` as a proper CI gate
  ("no new RSA < 3072", "internet-facing TLS must offer ML-KEM by 2027").
- Per-finding remediation recipes (→ ML-KEM / ML-DSA, hybrid TLS rollout).

Issues and PRs welcome.

## A note on scope

cryptarch reads the unauthenticated handshake/negotiation and public
certificates only. It does not log in, send credentials, or attempt exploits —
it's the crypto-inventory equivalent of `sslscan`, not a pentest tool. Scan
hosts you are authorised to scan.

## License

Apache 2.0 — see [LICENSE](LICENSE).
