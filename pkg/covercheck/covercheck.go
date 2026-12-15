package covercheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type Verdict string

const (
	VerdictSuitable Verdict = "SUITABLE"
	VerdictWarn     Verdict = "WARN"
	VerdictReject   Verdict = "REJECT"
)

type CoverReport struct {
	Domain       string   `json:"domain"`
	TargetAddr   string   `json:"target_addr,omitempty"`
	ResolvedIPs  []string `json:"resolved_ips,omitempty"`
	DNSRTTMs     float64  `json:"dns_rtt_ms,omitempty"`
	TCPRTTMs     float64  `json:"tcp_rtt_ms,omitempty"`
	TLSRTTMs     float64  `json:"tls_rtt_ms,omitempty"`
	TLSVersion   string   `json:"tls_version,omitempty"`
	ALPN         string   `json:"alpn,omitempty"`
	CertDaysLeft int      `json:"cert_days_left,omitempty"`
	HTTPStatus   int      `json:"http_status,omitempty"`
	Verdict      Verdict  `json:"verdict"`
	Reasons      []string `json:"reasons,omitempty"`
}

// CheckCoverDomain audits a candidate Fake-TLS SNI domain (TLS 1.3, ALPN h2, X25519, cert validity).
func CheckCoverDomain(ctx context.Context, domain string, timeout time.Duration) CoverReport {
	return checkTarget(ctx, domain, net.JoinHostPort(domain, "443"), nil, timeout)
}

func checkTarget(ctx context.Context, sni, addr string, rootCAs *x509.CertPool, timeout time.Duration) CoverReport {
	rep := CoverReport{
		Domain:     sni,
		TargetAddr: addr,
		Verdict:    VerdictSuitable,
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	hostOnly, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		hostOnly = sni
	}

	if net.ParseIP(hostOnly) == nil {
		t0 := time.Now()
		ips, err := (&net.Resolver{}).LookupIP(ctx, "ip", hostOnly)
		rep.DNSRTTMs = ms(time.Since(t0))
		if err != nil {
			rep.Verdict = VerdictReject
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("DNS lookup failed: %v", err))
			return rep
		}
		for _, ip := range ips {
			rep.ResolvedIPs = append(rep.ResolvedIPs, ip.String())
		}
	}

	tTCP := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		rep.Verdict = VerdictReject
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("TCP dial failed: %v", err))
		return rep
	}
	rep.TCPRTTMs = ms(time.Since(tTCP))

	tlsCfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:            rootCAs,
		InsecureSkipVerify: false,
	}

	tTLS := time.Now()
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		rep.Verdict = VerdictReject
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("TLS handshake failed: %v", err))
		return rep
	}
	rep.TLSRTTMs = ms(time.Since(tTLS))

	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	rep.TLSVersion = tlsVersionName(state.Version)
	rep.ALPN = state.NegotiatedProtocol

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		days := int(time.Until(leaf.NotAfter).Hours() / 24)
		rep.CertDaysLeft = days
		if days < 14 {
			rep.Verdict = escalate(rep.Verdict, VerdictWarn)
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("certificate expires in %d days", days))
		}
	}

	if state.Version != tls.VersionTLS13 {
		rep.Verdict = VerdictReject
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("TLS 1.3 required for Fake-TLS SNI (negotiated %s)", rep.TLSVersion))
	}

	if state.NegotiatedProtocol != "h2" {
		rep.Verdict = escalate(rep.Verdict, VerdictWarn)
		alpnLabel := state.NegotiatedProtocol
		if alpnLabel == "" {
			alpnLabel = "none"
		}
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("ALPN h2 not negotiated (got %s)", alpnLabel))
	}

	// Quick HTTP HEAD check without following redirects
	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: true,
			DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout}).DialContext(c, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+sni+"/", nil)
	if err == nil {
		resp, herr := httpClient.Do(req)
		if herr == nil {
			rep.HTTPStatus = resp.StatusCode
			_ = resp.Body.Close()
			if resp.StatusCode >= 500 {
				rep.Verdict = escalate(rep.Verdict, VerdictWarn)
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("HTTP HEAD returned %d", resp.StatusCode))
			}
		}
	}

	return rep
}

func NormalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx != -1 {
		d = d[:idx]
	}
	return strings.TrimSuffix(d, ".")
}

func escalate(cur, next Verdict) Verdict {
	if cur == VerdictReject || next == VerdictReject {
		return VerdictReject
	}
	if cur == VerdictWarn || next == VerdictWarn {
		return VerdictWarn
	}
	return VerdictSuitable
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}
