package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mtproto-lab/fake-tls-secret-generator/pkg/covercheck"
	"github.com/mtproto-lab/mtproto-proxy-checker/pkg/secret"
)

var version = "dev"

type GenerateOutput struct {
	UserLabel   string                  `json:"user_label"`
	Bundle      secret.EEBundle         `json:"bundle"`
	ServerIP    string                  `json:"server_ip"`
	Port        int                     `json:"port"`
	DNSRisk     bool                    `json:"dns_risk"`
	CoverReport *covercheck.CoverReport `json:"cover_report,omitempty"`
	TelemtTOML  string                  `json:"telemt_toml_snippet"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "generate":
		runGenerate(os.Args[2:])
	case "check-domain":
		runCheckDomain(os.Args[2:])
	case "--version", "version":
		fmt.Printf("ee-gen %s\n", version)
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage:
  ee-gen generate --domain <sni> --ip <bare-ip> [--port 443] [--name user] [--verify] [--allow-domain] [--json]
  ee-gen check-domain [--timeout 5s] [--json] <domain1> [domain2 ...]
  ee-gen --version
`)
}

func runGenerate(args []string) {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	domain := fs.String("domain", "", "Cover SNI domain for Fake-TLS (e.g. example.com)")
	ip := fs.String("ip", "", "Bare IPv4/IPv6 address of your proxy server (recommended over domain)")
	port := fs.Int("port", 443, "Proxy listening port")
	name := fs.String("name", "user1", "User label for telemt [access.users]")
	verify := fs.Bool("verify", false, "Audit cover domain for TLS 1.3 + ALPN h2 before generating")
	allowDomain := fs.Bool("allow-domain", false, "Allow domain name in --ip (not recommended due to DNS risk)")
	timeout := fs.Duration("timeout", 5*time.Second, "Timeout for --verify")
	jsonOut := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cleanDomain := covercheck.NormalizeDomain(*domain)
	if cleanDomain == "" {
		fmt.Fprintln(os.Stderr, "error: --domain is required")
		os.Exit(2)
	}
	cleanIP := strings.TrimSpace(*ip)
	if cleanIP == "" {
		fmt.Fprintln(os.Stderr, "error: --ip is required (bare IPv4/IPv6 strongly recommended)")
		os.Exit(2)
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintf(os.Stderr, "error: invalid --port %d\n", *port)
		os.Exit(2)
	}

	hk := secret.ClassifyHost(cleanIP)
	dnsRisk := hk == secret.HostDomain
	if dnsRisk && !*allowDomain {
		fmt.Fprintf(os.Stderr, "error: %q looks like a domain, not a bare IP. Using a domain in server= introduces DNS blocking/spoofing risk. Pass a bare IPv4/IPv6, or pass --allow-domain to override.\n", cleanIP)
		os.Exit(2)
	}

	var coverRep *covercheck.CoverReport
	if *verify {
		rep := covercheck.CheckCoverDomain(context.Background(), cleanDomain, *timeout)
		coverRep = &rep
		if rep.Verdict == covercheck.VerdictReject {
			fmt.Fprintf(os.Stderr, "error: cover domain %q rejected: %s\n", cleanDomain, strings.Join(rep.Reasons, "; "))
			os.Exit(1)
		}
	}

	var coreKey [16]byte
	if _, err := rand.Read(coreKey[:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: CSPRNG failure: %v\n", err)
		os.Exit(1)
	}

	bundle, err := secret.BuildEESecret(coreKey, cleanDomain, cleanIP, *port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	tomlSnippet := fmt.Sprintf("[censorship]\ntls_domain = %q\nmask = true\ntls_emulation = true\n\n[access.users]\n%s = %q\n", cleanDomain, *name, bundle.CoreKeyHex)

	out := GenerateOutput{
		UserLabel:   *name,
		Bundle:      bundle,
		ServerIP:    cleanIP,
		Port:        *port,
		DNSRisk:     dnsRisk,
		CoverReport: coverRep,
		TelemtTOML:  tomlSnippet,
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	if dnsRisk {
		fmt.Printf("WARNING: domain %q used in server= (DNS risk; bare IP recommended)\n\n", cleanIP)
	}
	if coverRep != nil {
		fmt.Printf("Cover domain check : %s (%s, ALPN=%s, TLS RTT=%.1f ms)\n\n", coverRep.Verdict, coverRep.TLSVersion, coverRep.ALPN, coverRep.TLSRTTMs)
	}
	fmt.Printf("1. telemt [access.users] key (32-hex ONLY, no ee prefix):\n   %s = %q\n\n", *name, bundle.CoreKeyHex)
	fmt.Printf("2. Client Fake-TLS (ee) secret:\n   hex       : %s\n   base64url : %s\n\n", bundle.EEHex, bundle.EEBase64URL)
	fmt.Printf("3. Ready client links:\n   tg://     : %s\n   https://  : %s\n\n", bundle.TGLink, bundle.HTTPSLink)
	fmt.Printf("4. telemt config.toml snippet:\n%s", tomlSnippet)
}

func runCheckDomain(args []string) {
	fs := flag.NewFlagSet("check-domain", flag.ExitOnError)
	timeout := fs.Duration("timeout", 5*time.Second, "Per-domain TLS audit timeout")
	jsonOut := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	domains := fs.Args()
	if len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "error: pass at least one domain to check")
		os.Exit(2)
	}

	reports := make([]covercheck.CoverReport, 0, len(domains))
	for _, d := range domains {
		norm := covercheck.NormalizeDomain(d)
		if norm == "" {
			continue
		}
		reports = append(reports, covercheck.CheckCoverDomain(context.Background(), norm, *timeout))
	}

	sort.SliceStable(reports, func(i, j int) bool {
		ri, rj := verdictRank(reports[i].Verdict), verdictRank(reports[j].Verdict)
		if ri != rj {
			return ri < rj
		}
		return reports[i].TLSRTTMs < reports[j].TLSRTTMs
	})

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reports)
		return
	}

	anySuitable := false
	for _, r := range reports {
		if r.Verdict == covercheck.VerdictSuitable {
			anySuitable = true
		}
		fmt.Printf("[%s] %s  TLS=%s  ALPN=%s  DNS=%.1fms  TCP=%.1fms  TLS=%.1fms",
			r.Verdict, r.Domain, emptyDash(r.TLSVersion), emptyDash(r.ALPN), r.DNSRTTMs, r.TCPRTTMs, r.TLSRTTMs)
		if r.CertDaysLeft > 0 {
			fmt.Printf("  Cert=%dd", r.CertDaysLeft)
		}
		if len(r.Reasons) > 0 {
			fmt.Printf("  (%s)", strings.Join(r.Reasons, "; "))
		}
		fmt.Println()
	}
	if !anySuitable {
		os.Exit(1)
	}
}

func verdictRank(v covercheck.Verdict) int {
	switch v {
	case covercheck.VerdictSuitable:
		return 0
	case covercheck.VerdictWarn:
		return 1
	default:
		return 2
	}
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
