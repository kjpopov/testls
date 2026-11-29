// End-to-end ECH interoperability fixture. Only Go's standard library and loopback are used.
package servers

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// vector prefixes a short fixture value with its TLS uint16 length.
func vector(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }

// configKey generates a fresh RFC 9849 config and the matching private key for Go's TLS server.
func configKey(t *testing.T) tls.EncryptedClientHelloKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contents := append([]byte{1, 0, 0x20}, vector(key.PublicKey().Bytes())...)
	contents = append(contents, vector([]byte{0, 1, 0, 1})...) // HKDF-SHA256 / AES-128-GCM
	const outer = "public.example.org"
	contents = append(contents, 0, byte(len(outer)))
	contents = append(contents, outer...)
	contents = append(contents, 0, 0) // no extensions
	return tls.EncryptedClientHelloKey{Config: append([]byte{0xfe, 0x0d}, vector(contents)...), PrivateKey: key.Bytes(), SendAsRetry: true}
}

// resolver answers exactly one origin's HTTPS question, ignoring unrelated requests.
func resolver(t *testing.T, owner string, config []byte) string {
	t.Helper()
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	var q []byte
	for _, label := range strings.Split(owner, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 65, 0, 1)
	go func() {
		var buf [2048]byte
		for {
			n, peer, e := sock.ReadFrom(buf[:])
			if e != nil {
				return
			}
			if n < 12+len(q) || !bytes.EqualFold(buf[12:12+len(q)], q) {
				continue
			}
			reply := append([]byte{}, buf[:2]...)
			reply = append(reply, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
			reply = append(reply, buf[12:12+len(q)]...)
			reply = append(reply, 0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 1)
			rdata := []byte{0, 1, 0}
			if config != nil {
				rdata = append(rdata, 0, 5)
				rdata = append(rdata, vector(vector(config))...)
			}
			reply = append(reply, vector(rdata)...)
			_, _ = sock.WriteTo(reply, peer)
		}
	}()
	return sock.LocalAddr().String()
}

// TestECH distinguishes authenticated acceptance from a DNS advertisement against a real TLS server.
func TestECH(t *testing.T) {
	bin := os.Getenv("TESTLS_BIN")
	if bin == "" {
		t.Fatal("set TESTLS_BIN to the built CLI's absolute path")
	}
	dir := filepath.Join("..", "..", "target", "ocsp-fixtures")
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "ech.pem"), filepath.Join(dir, "ech.key"))
	if err != nil {
		t.Fatal(err)
	}
	key := configKey(t)
	// A subtest can pause one ECH handshake without delaying the ordinary scan.
	pause := make(chan chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		GetEncryptedClientHelloKeys: func(hello *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			if hello.ServerName == "public.example.org" {
				select {
				case resume := <-pause:
					<-resume
				default:
				}
			}
			return []tls.EncryptedClientHelloKey{key}, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	const inner = "inner.example.org"
	owner := func(name string) string { return "_" + port + "._https." + name }
	run := func(t *testing.T, name, dns string, trusted bool) (map[string]any, int) {
		t.Helper()
		args := []string{addr, "--sni", name, "--profile", "quick", "--format", "json", "--read-timeout", "2"}
		if trusted {
			args = append(args, "--ca-file", filepath.Join(dir, "ca.pem"))
		}
		if dns != "" {
			args = append(args, "--ech", "--dns-server", dns)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		out, err := cmd.Output()
		if err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1) {
			t.Fatalf("scan: %v: %s", err, out)
		}
		var report map[string]any
		if err := json.Unmarshal(out, &report); err != nil {
			t.Fatal(err)
		}
		return report, cmd.ProcessState.ExitCode()
	}
	baseline, code := run(t, inner, "", true)
	if _, ok := baseline["ech"]; ok {
		t.Fatal("ECH enabled by default")
	}
	t.Run("silent DNS", func(t *testing.T) {
		// The fixture will ignore requests because this is not the queried owner.
		report, rc := run(t, inner, resolver(t, "unrelated.test", nil), true)
		e, ok := report["ech"].(map[string]any)
		if !ok || e["status"] != "inconclusive" || rc != code || !reflect.DeepEqual(report["grade"], baseline["grade"]) || !reflect.DeepEqual(report["findings"], baseline["findings"]) {
			t.Fatalf("unexpected result for DNS timeout: %v (exit %d)", e, rc)
		}
	})
	t.Run("wrong inner name", func(t *testing.T) {
		// The certificate covers the outer public name and the CA is trusted.
		// Only the requested inner identity is missing from the certificate.
		const wrong = "other.example.org"
		report, _ := run(t, wrong, resolver(t, owner(wrong), key.Config), true)
		e, ok := report["ech"].(map[string]any)
		if !ok || e["status"] != "advertised" {
			t.Fatalf("expected advertisement without authenticated acceptance, got %v", e)
		}
	})
	t.Run("silent ECH handshake", func(t *testing.T) {
		resume := make(chan struct{})
		defer close(resume)
		pause <- resume
		report, rc := run(t, inner, resolver(t, owner(inner), key.Config), true)
		e, ok := report["ech"].(map[string]any)
		if !ok || e["status"] != "advertised" || e["reason"] != "handshake timed out" || rc != code {
			t.Fatalf("expected advertisement to survive the handshake timeout, got %v (exit %d)", e, rc)
		}
	})
	for _, tc := range []struct {
		name    string
		cfg     []byte
		trusted bool
		status  string
	}{{"accepted", key.Config, true, "confirmed"}, {"stale key", configKey(t).Config, true, "advertised"}, {"untrusted", key.Config, false, "advertised"}, {"absent", nil, true, "not_advertised"}} {
		t.Run(tc.name, func(t *testing.T) {
			report, rc := run(t, inner, resolver(t, owner(inner), tc.cfg), tc.trusted)
			e, ok := report["ech"].(map[string]any)
			if !ok || e["status"] != tc.status {
				t.Fatalf("want %s, got %v", tc.status, e)
			}
			if tc.trusted && (rc != code || !reflect.DeepEqual(report["grade"], baseline["grade"]) || !reflect.DeepEqual(report["findings"], baseline["findings"])) {
				t.Fatal("ECH changed findings, grade or exit status")
			}
		})
	}
}
