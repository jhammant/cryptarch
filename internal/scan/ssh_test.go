package scan

import (
	"bufio"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
)

func nameList(items []string) []byte {
	var s string
	for i, it := range items {
		if i > 0 {
			s += ","
		}
		s += it
	}
	out := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(out, uint32(len(s)))
	copy(out[4:], s)
	return out
}

// buildKexInitPayload assembles a valid SSH_MSG_KEXINIT payload.
func buildKexInitPayload(kex, hostkey, enc []string) []byte {
	p := []byte{20}                    // SSH_MSG_KEXINIT
	p = append(p, make([]byte, 16)...) // cookie
	p = append(p, nameList(kex)...)
	p = append(p, nameList(hostkey)...)
	p = append(p, nameList(enc)...)                       // enc c2s
	p = append(p, nameList(enc)...)                       // enc s2c
	p = append(p, nameList([]string{"hmac-sha2-256"})...) // mac c2s
	p = append(p, nameList([]string{"hmac-sha2-256"})...) // mac s2c
	p = append(p, nameList([]string{"none"})...)          // comp c2s
	p = append(p, nameList([]string{"none"})...)          // comp s2c
	p = append(p, nameList(nil)...)                       // lang c2s
	p = append(p, nameList(nil)...)                       // lang s2c
	p = append(p, 0)                                      // first_kex_packet_follows
	p = append(p, 0, 0, 0, 0)                             // reserved
	return p
}

// wrapPacket frames a payload as a cleartext SSH binary packet (RFC 4253 §6).
func wrapPacket(payload []byte) []byte {
	const block = 8
	padLen := block - ((5 + len(payload)) % block)
	if padLen < 4 {
		padLen += block
	}
	pktLen := 1 + len(payload) + padLen
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, uint32(pktLen))
	out = append(out, byte(padLen))
	out = append(out, payload...)
	out = append(out, make([]byte, padLen)...)
	return out
}

func TestParseKexInit(t *testing.T) {
	payload := buildKexInitPayload(
		[]string{"curve25519-sha256", "mlkem768x25519-sha256"},
		[]string{"rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		[]string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
	)
	ki, err := parseKexInit(payload)
	if err != nil {
		t.Fatalf("parseKexInit: %v", err)
	}
	if len(ki.KexAlgos) != 2 || ki.KexAlgos[0] != "curve25519-sha256" {
		t.Errorf("KexAlgos = %v", ki.KexAlgos)
	}
	if len(ki.HostKeyAlgos) != 3 {
		t.Errorf("HostKeyAlgos = %v", ki.HostKeyAlgos)
	}
	if ki.EncryptionC2S[0] != "chacha20-poly1305@openssh.com" {
		t.Errorf("EncryptionC2S = %v", ki.EncryptionC2S)
	}
}

func TestParseKexInitRejectsOther(t *testing.T) {
	if _, err := parseKexInit([]byte{21, 0, 0}); err == nil {
		t.Fatal("expected error for non-KEXINIT payload")
	}
}

func TestFindingsFromKexInit(t *testing.T) {
	ki := kexInit{
		KexAlgos:      []string{"curve25519-sha256", "mlkem768x25519-sha256"},
		HostKeyAlgos:  []string{"rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		EncryptionC2S: []string{"chacha20-poly1305@openssh.com"},
	}
	f := findingsFromKexInit(ki)

	ecdh, ok := findByAlgo(f, "ECDH")
	if !ok || ecdh.Quantum != model.QuantumBroken {
		t.Errorf("want broken ECDH kex, got %+v", f)
	}
	mlkem, ok := findByAlgo(f, "ML-KEM")
	if !ok || mlkem.Quantum != model.QuantumSafe {
		t.Errorf("want safe ML-KEM kex, got %+v", f)
	}
	for _, want := range []string{"RSA", "ECDSA", "EdDSA"} {
		if _, ok := findByAlgo(f, want); !ok {
			t.Errorf("missing host-key finding %s in %+v", want, f)
		}
	}
	if cipher, ok := findByAlgo(f, "ChaCha20"); !ok || cipher.Quantum != model.QuantumSafe {
		t.Errorf("want safe ChaCha20 cipher, got %+v", f)
	}
}

func TestSSHExchangeOverPipe(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		_, _ = br.ReadString('\n') // consume client banner
		_, _ = server.Write([]byte("SSH-2.0-TestServer\r\n"))
		payload := buildKexInitPayload(
			[]string{"curve25519-sha256"},
			[]string{"ssh-ed25519"},
			[]string{"aes256-gcm@openssh.com"},
		)
		_, _ = server.Write(wrapPacket(payload))
	}()

	type res struct {
		banner string
		ki     kexInit
		err    error
	}
	ch := make(chan res, 1)
	go func() {
		b, ki, err := sshExchange(client)
		ch <- res{b, ki, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("sshExchange: %v", r.err)
		}
		if r.banner != "SSH-2.0-TestServer" {
			t.Errorf("banner = %q", r.banner)
		}
		if len(r.ki.KexAlgos) != 1 || r.ki.KexAlgos[0] != "curve25519-sha256" {
			t.Errorf("KexAlgos = %v", r.ki.KexAlgos)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("sshExchange timed out")
	}
}
