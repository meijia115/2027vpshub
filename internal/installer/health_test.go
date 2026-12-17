package installer

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRealHTTPSHealthTrustsOnlyTheGeneratedCertificate(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server.key")
	certPath := filepath.Join(dir, "server.crt")
	if err := writeFakeCertificate([]string{
		"-keyout", keyPath, "-out", certPath,
		"-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
	}, time.Now()); err != nil {
		t.Fatalf("generate test certificate: %v", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load pair: %v", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"status":"ok","service":"vpshub","version":"test"}`)
	})
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
	}
	tlsListener := tls.NewListener(listener, server.TLSConfig)
	go func() { _ = server.Serve(tlsListener) }()
	defer server.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	ops := newRealOps(realRunner{})
	if err := ops.CheckHealth(context.Background(), port, certPEM); err != nil {
		t.Fatalf("CheckHealth with the generated certificate failed: %v", err)
	}

	// A different self-signed certificate for the same host/port must not be
	// accepted: health checking never disables TLS verification.
	otherKey := filepath.Join(dir, "other.key")
	otherCert := filepath.Join(dir, "other.crt")
	if err := writeFakeCertificate([]string{
		"-keyout", otherKey, "-out", otherCert,
		"-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
	}, time.Now()); err != nil {
		t.Fatalf("generate other certificate: %v", err)
	}
	otherPEM, err := os.ReadFile(otherCert)
	if err != nil {
		t.Fatalf("read other cert: %v", err)
	}
	if err := ops.CheckHealth(context.Background(), port, otherPEM); err == nil {
		t.Fatal("CheckHealth accepted a certificate other than the installed one")
	}
}
