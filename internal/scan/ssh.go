package scan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/jhammant/cryptarch/internal/classify"
	"github.com/jhammant/cryptarch/internal/model"
)

const sshClientBanner = "SSH-2.0-cryptarch\r\n"

// SSH connects to an SSH endpoint and reads the server's KEXINIT to learn which
// key-exchange, host-key and cipher algorithms it offers. No authentication is
// attempted — we only read the unencrypted algorithm negotiation.
func SSH(target string, timeout time.Duration) model.Asset {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	host, addr := splitTarget(target, "22")
	a := model.Asset{
		Type:     model.AssetSSHEndpoint,
		Target:   addr,
		Exposure: exposureOf(host),
		Meta:     map[string]string{},
	}

	conn, err := (&net.Dialer{Timeout: timeout}).Dial("tcp", addr)
	if err != nil {
		a.Errors = append(a.Errors, "dial: "+err.Error())
		return a
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	banner, ki, err := sshExchange(conn)
	if err != nil {
		a.Errors = append(a.Errors, "ssh: "+err.Error())
		return a
	}
	a.Meta["ssh_banner"] = banner
	a.Meta["kex_offered"] = strings.Join(ki.KexAlgos, ",")
	a.Meta["hostkey_offered"] = strings.Join(ki.HostKeyAlgos, ",")
	a.Findings = append(a.Findings, findingsFromKexInit(ki)...)
	return a
}

// findingsFromKexInit converts a parsed KEXINIT into deduplicated findings.
func findingsFromKexInit(ki kexInit) []model.Finding {
	var out []model.Finding

	// Key exchange: the server's first preference. If that preference is
	// classical but a post-quantum option is offered further down the list, add
	// a note — but don't double-report when the preference is already PQ.
	if len(ki.KexAlgos) > 0 {
		out = append(out, classify.KeyExchange(ki.KexAlgos[0]))
		if !isPQKex(ki.KexAlgos[0]) {
			for _, k := range ki.KexAlgos[1:] {
				if isPQKex(k) {
					f := classify.KeyExchange(k)
					f.Detail = "Post-quantum hybrid key exchange also offered (" + k + ")"
					out = append(out, f)
					break
				}
			}
		}
	}

	// Host keys: one finding per distinct algorithm family.
	seen := map[string]bool{}
	for _, hk := range ki.HostKeyAlgos {
		f := classify.PublicKey(hk, 0)
		if seen[f.Algorithm] {
			continue
		}
		seen[f.Algorithm] = true
		f.Detail = "SSH host key (" + hk + ")"
		out = append(out, f)
	}

	// Bulk cipher: server's first preference.
	if len(ki.EncryptionC2S) > 0 {
		out = append(out, classify.SymmetricCipher(ki.EncryptionC2S[0]))
	}
	return out
}

func isPQKex(name string) bool {
	u := strings.ToUpper(name)
	return strings.Contains(u, "MLKEM") || strings.Contains(u, "ML-KEM") ||
		strings.Contains(u, "SNTRUP") || strings.Contains(u, "KYBER")
}

// kexInit is the subset of an SSH_MSG_KEXINIT we care about.
type kexInit struct {
	KexAlgos      []string
	HostKeyAlgos  []string
	EncryptionC2S []string
}

// sshExchange performs the banner exchange and reads the server's KEXINIT. It
// operates on any net.Conn so it can be driven by an in-memory pipe in tests.
func sshExchange(conn net.Conn) (banner string, ki kexInit, err error) {
	if _, err = conn.Write([]byte(sshClientBanner)); err != nil {
		return "", ki, err
	}
	r := bufio.NewReader(conn)
	banner, err = readServerBanner(r)
	if err != nil {
		return "", ki, err
	}
	payload, err := readPacket(r)
	if err != nil {
		return banner, ki, err
	}
	ki, err = parseKexInit(payload)
	return banner, ki, err
}

// readServerBanner reads lines until the SSH identification string appears.
// Servers may emit informational lines first (RFC 4253 §4.2).
func readServerBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < 100; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
	}
	return "", errors.New("no SSH identification string")
}

// readPacket reads one cleartext SSH binary packet and returns its payload.
func readPacket(r *bufio.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := readFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 || pktLen > 64*1024 {
		return nil, errors.New("implausible packet length")
	}
	buf := make([]byte, pktLen)
	if _, err := readFull(r, buf); err != nil {
		return nil, err
	}
	padLen := int(buf[0])
	if padLen+1 > len(buf) {
		return nil, errors.New("bad padding length")
	}
	return buf[1 : len(buf)-padLen], nil
}

// parseKexInit decodes the name-lists from a KEXINIT payload. It is a pure
// function over bytes, which keeps it trivially testable.
func parseKexInit(p []byte) (kexInit, error) {
	var ki kexInit
	if len(p) < 17 || p[0] != 20 { // SSH_MSG_KEXINIT
		return ki, errors.New("not a KEXINIT packet")
	}
	pos := 17 // 1 byte message id + 16 byte cookie
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		nl, next, err := readNameList(p, pos)
		if err != nil {
			return ki, err
		}
		lists = append(lists, nl)
		pos = next
	}
	ki.KexAlgos = lists[0]
	ki.HostKeyAlgos = lists[1]
	ki.EncryptionC2S = lists[2]
	return ki, nil
}

func readNameList(b []byte, pos int) ([]string, int, error) {
	if pos+4 > len(b) {
		return nil, pos, errors.New("truncated name-list length")
	}
	n := int(binary.BigEndian.Uint32(b[pos:]))
	pos += 4
	if pos+n > len(b) {
		return nil, pos, errors.New("truncated name-list body")
	}
	s := string(b[pos : pos+n])
	pos += n
	if s == "" {
		return nil, pos, nil
	}
	return strings.Split(s, ","), pos, nil
}

func readFull(r *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
