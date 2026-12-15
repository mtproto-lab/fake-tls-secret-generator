package covercheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCheckTargetTLS13AndTLS12Rejection(t *testing.T) {
	t.Run("tls13_h2_suitable", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
		}
		srv.StartTLS()
		defer srv.Close()

		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		addr := strings.TrimPrefix(srv.URL, "https://")

		rep := checkTarget(context.Background(), "127.0.0.1", addr, pool, 3*time.Second)
		if rep.Verdict != VerdictSuitable {
			t.Fatalf("expected SUITABLE, got %s (reasons: %v)", rep.Verdict, rep.Reasons)
		}
		if rep.TLSVersion != "TLS 1.3" || rep.ALPN != "h2" {
			t.Fatalf("unexpected TLS/ALPN: %s / %s", rep.TLSVersion, rep.ALPN)
		}
	})

	t.Run("tls12_only_rejected", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
		srv.StartTLS()
		defer srv.Close()

		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		addr := strings.TrimPrefix(srv.URL, "https://")

		rep := checkTarget(context.Background(), "127.0.0.1", addr, pool, 3*time.Second)
		if rep.Verdict != VerdictReject {
			t.Fatalf("expected REJECT for TLS 1.2-only server, got %s (%v)", rep.Verdict, rep.Reasons)
		}
	})
}
