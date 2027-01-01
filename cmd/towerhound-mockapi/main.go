// towerhound-mockapi: DEVELOPMENT ONLY. An in-memory mock API implementing the /agent/v1 protocol.
// It generates a self-signed TLS certificate; point the agent at it with SSL_CERT_FILE=<cert>.
// It is not part of the agent binary and is not included in CI release builds.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/mockapi"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address (development only)")
	tokens := flag.String("token", "th_enr_7Hq2Lw9Xc4Vb8Nm1Pz6Rt3Ys5Ka0Dg2F", "valid enrollment tokens (comma-separated)")
	certOut := flag.String("cert", "mockapi-cert.pem", "file to write the generated certificate to (agent: SSL_CERT_FILE)")
	dump := flag.String("dump", "", "directory to write received request bodies (decompressed JSON) to")
	demo := flag.Bool("demo-commands", false, "after the first heartbeat, queue sample commands signed with the test key")
	fast := flag.Bool("fast", true, "short intervals (heartbeat 30 s, poll 5 s, ingest 10/60 s)")
	updateFile := flag.String("update", "", "file holding a release envelope (release.json) returned as heartbeat `update`; re-read on every heartbeat, missing or empty = null")
	static := flag.String("static", "", "directory served for paths outside /agent/v1 (a local copy of the download host: install.sh, agent/...)")
	flag.Parse()

	cert, err := selfSigned(*certOut)
	if err != nil {
		log.Fatal(err)
	}
	s := mockapi.New(strings.Split(*tokens, ",")...)
	if *fast {
		s.Intervals = api.Intervals{Heartbeat: 30, CommandPoll: 5, IngestActive: 10, IngestIdle: 60}
	}
	if *updateFile != "" {
		s.Update = func() json.RawMessage {
			b, err := os.ReadFile(*updateFile)
			if err != nil || len(strings.TrimSpace(string(b))) == 0 {
				return nil
			}
			return json.RawMessage(b)
		}
	}
	queued := false
	s.OnEvent = func(e mockapi.Event) {
		fmt.Printf("%s %-4s %-62s → %d %s\n", e.At.UTC().Format("15:04:05"), e.Method, e.Path, e.Status, e.Note)
		if *dump != "" {
			writeDump(s, *dump)
		}
		if *demo && !queued && strings.HasSuffix(e.Path, "/heartbeat") && e.Status == 200 {
			queued = true
			for _, id := range s.AgentIDsLocked() {
				queueDemo(s, id)
			}
		}
	}
	var handler http.Handler = s
	if *static != "" {
		files := http.FileServer(http.Dir(*static))
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, s.Prefix+"/") {
				s.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/" {
				r.URL.Path = "/install.sh" // like the download host: the root serves the installer
			}
			fmt.Printf("%s %-4s %s (static)\n", time.Now().UTC().Format("15:04:05"), r.Method, r.URL.Path)
			files.ServeHTTP(w, r)
		})
	}
	srv := &http.Server{Addr: *addr, Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("towerhound-mockapi https://%s/agent/v1 (certificate: %s)\n", *addr, *certOut)
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		srv.Close()
	}()
	if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func queueDemo(s *mockapi.Server, agentID string) {
	now := time.Now().Unix()
	mk := func(id, action string, args map[string]any) map[string]any {
		return map[string]any{"v": 1, "id": id, "agent_id": agentID, "action": action, "args": args, "issued_at": now, "expires_at": now + 900,
			"requested_by": map[string]any{"id": "01JD0P2R4T6V8X0Z2B4D6F8H0J", "name": "Demo User"}}
	}
	sid := map[string]any{"scan_id": "261205-2034.1737497"}
	file := map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "scan_id": "261205-2034.1737497", "file": "/var/www/example.com/a.php"}
	s.QueueCommandLocked(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", mk("01JF9A2C4E6G8J0K2M4P6R8T0A", "quarantine", file)))
	s.QueueCommandLocked(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", mk("01JF9A2C4E6G8J0K2M4P6R8T0B", "scan_all", map[string]any{"path": "/etc/"})))
	s.QueueCommandLocked(mockapi.SignCommand(mockapi.TestCommandSeed, "cmd-test-1", mk("01JF9A2C4E6G8J0K2M4P6R8T0C", "kill", sid)))
	s.QueueCommandLocked(mockapi.SignCommand(strings.Repeat("11", 32), "cmd-test-1", mk("01JF9A2C4E6G8J0K2M4P6R8T0D", "kill", sid)))
}

func writeDump(s *mockapi.Server, dir string) {
	os.MkdirAll(dir, 0o755)
	for _, in := range s.IngestsLocked() {
		os.WriteFile(filepath.Join(dir, "ingest-"+in.BatchID+".json"), in.Body, 0o644)
	}
	for i, hb := range s.HeartbeatsLocked() {
		b, _ := json.MarshalIndent(hb, "", "  ")
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("heartbeat-%03d.json", i)), b, 0o644)
	}
	for i, e := range s.EnrollsLocked() {
		b, _ := json.MarshalIndent(e, "", "  ")
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("enroll-%03d.json", i)), b, 0o644)
	}
	for id, rs := range s.ResultsLocked() {
		for i, r := range rs {
			os.WriteFile(filepath.Join(dir, fmt.Sprintf("result-%s-%d.json", id, i)), r, 0o644)
		}
	}
}

func selfSigned(out string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "towerhound-mockapi"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(out, pemBytes, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
