package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Confidence levels of a result.
const (
	confProven = "proven" // the WAF blocks a test request and the origin serves it
	confHigh   = "high"   // same content, or similar content and a certificate for the domain
	confMedium = "medium" // over the threshold with weaker evidence
	confLow    = "low"    // a certificate for the domain, but no page to compare with
)

// reference is what is known about the public site before looking at candidates.
type reference struct {
	Domain string
	WAF    string
	Page   *page // nil when the WAF did not let us see the real page
}

// certEvidence is what the certificate of a candidate says about the domain.
type certEvidence struct {
	Match    bool // it is valid for the domain
	Exact    bool // it names the domain, not only a wildcard that covers it
	OriginCA bool // issued by Cloudflare Origin CA, only useful behind Cloudflare
}

// fetchCert returns the certificate a server presents when asked for sni.
func fetchCert(ctx context.Context, ip, sni string, port int, timeout time.Duration) (*x509.Certificate, error) {
	if err := waitRateLimit(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := tcpDial(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate returned")
	}
	return certs[0], nil
}

// certCovers tells whether a certificate is for domain. Browsers and Go ignore
// the common name, but many origins still have a self-signed certificate with
// the name only there: the WAF in front accepts it.
func certCovers(cert *x509.Certificate, domain string) bool {
	if cert.VerifyHostname(domain) == nil {
		return true
	}
	if len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.URIs)+len(cert.EmailAddresses) > 0 {
		return false
	}
	return coveringName([]string{strings.ToLower(cert.Subject.CommonName)}, strings.ToLower(domain)) != ""
}

// checkCert compares the certificate with the domain, not with the one the
// public site shows: that one belongs to the WAF and never matches.
func checkCert(cert *x509.Certificate, domain string) certEvidence {
	ev := certEvidence{Match: certCovers(cert, domain)}
	if ev.Match {
		isDomain := func(n string) bool { return strings.EqualFold(n, domain) }
		ev.Exact = slices.ContainsFunc(cert.DNSNames, isDomain) || (len(cert.DNSNames) == 0 && isDomain(cert.Subject.CommonName))
		for _, ou := range cert.Issuer.OrganizationalUnit {
			if strings.Contains(strings.ToLower(ou), "cloudflare origin") {
				ev.OriginCA = true
			}
		}
	}
	return ev
}

// edgeCookies are set by the WAF or CDN, not by the application.
var edgeCookies = []string{"__cf", "cf_", "_cfuvid", "incap_ses", "visid_incap", "nlbi_", "ak_bmsc", "bm_", "_abck", "awsalb", "aws-waf", "sucuri_", "datadome", "__ddg"}

func appCookies(h http.Header) map[string]int {
	names := map[string]int{}
next:
	for _, c := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		for _, p := range edgeCookies {
			if strings.HasPrefix(strings.ToLower(name), p) {
				continue next
			}
		}
		names[name] = 1
	}
	return names
}

// compareHeaders compares the headers that come from the application. ok is
// false when the public site shows none of them. Server is only used when no
// WAF rewrites it.
func compareHeaders(ref, cand http.Header, waf string) (score float64, ok bool) {
	names := []string{"X-Powered-By", "X-Generator", "X-AspNet-Version", "Content-Language"}
	if waf == "" {
		names = append(names, "Server")
	}
	match, total := 0.0, 0.0
	for _, n := range names {
		if v := ref.Get(n); v != "" {
			total++
			if v == cand.Get(n) {
				match++
			}
		}
	}
	if c := appCookies(ref); len(c) > 0 {
		total++
		match += dice(c, appCookies(cand))
	}
	if total == 0 {
		return 0, false
	}
	return match / total, true
}

// evidence gathers the signals about one candidate. A signal that could not be
// measured is left out of the score instead of counting as a failure.
type evidence struct {
	Content, Headers      float64
	HasContent, HasTLS    bool
	HasHeaders            bool
	Cert                  certEvidence
	RefStatus, CandStatus int
}

// score returns the overall score, from 0 to 100, and how far to trust it.
func (e evidence) score() (float64, string) {
	if !e.HasContent {
		if e.Cert.Match {
			return 50, confLow
		}
		return 0, ""
	}
	sum, weight := 0.60*e.Content, 0.60
	if e.HasTLS {
		weight += 0.25
		if e.Cert.Match {
			sum += 0.25
		}
	}
	if e.HasHeaders {
		sum += 0.15 * e.Headers
		weight += 0.15
	}
	s := sum / weight
	if (e.RefStatus < 400) != (e.CandStatus < 400) {
		s -= 0.20
	}
	s = 100 * max(0, min(1, s))
	if e.Content >= 0.85 || (e.Content >= 0.50 && e.Cert.Match) {
		return s, confHigh
	}
	return s, confMedium
}

func schemeFor(port int) string {
	if isTLSPort(port) {
		return "https"
	}
	return "http"
}

// siteURL builds the URL of the site on a port, leaving the default ones out so
// that the Host header is the usual one.
func siteURL(domain string, port int, path string) string {
	scheme := schemeFor(port)
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		return scheme + "://" + domain + path
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, domain, port, path)
}

// verifyCandidate asks ip for the site, with its name in the Host header and in
// the TLS handshake, and returns a result when it looks like the origin.
func verifyCandidate(ctx context.Context, ref *reference, ip string, port int, source string, threshold float64, timeout time.Duration) *BypassResult {
	client, done := newPinnedClient(timeout, ref.Domain, ip)
	defer done()

	p, err := fetchPage(ctx, client, siteURL(ref.Domain, port, "/"), 1)
	if err != nil || p.Status >= 500 || behindSameWAF(p.Header, ref.WAF) {
		return nil
	}
	// Still a redirect after following the ones to itself: a load balancer that
	// only sends visitors to the public site, even if it has its certificate.
	if p.Status >= 300 && p.Status < 400 {
		return nil
	}

	ev := evidence{CandStatus: p.Status, HasTLS: isTLSPort(port)}
	if ev.HasTLS {
		if cert, err := fetchCert(ctx, ip, ref.Domain, port, timeout); err == nil {
			ev.Cert = checkCert(cert, ref.Domain)
		}
	}
	bare := ref.Page != nil && ref.Page.isBare()
	if bare && (p.Status != ref.Page.Status || !ev.Cert.Match) {
		return nil
	}
	// An error that the server gives to any name says nothing about this one.
	sharedError := false
	if (bare || ref.Page == nil) && p.Status >= 400 && ev.Cert.Match && answersAnyName(ctx, ref.Domain, ip, port, p, timeout) {
		if !bare || !ev.Cert.Exact {
			return nil
		}
		// With a certificate for the site it may still be a server with nothing
		// else in it. The same login prompt confirms it.
		sharedError = p.Header.Get(realmHeader) == "" || p.Header.Get(realmHeader) != ref.Page.Header.Get(realmHeader)
	}
	if ref.Page != nil {
		ev.RefStatus = ref.Page.Status
		ev.Content, ev.HasContent = comparePages(ref.Page, p)
		if p.Status < 400 {
			ev.Headers, ev.HasHeaders = compareHeaders(ref.Page.Header, p.Header, ref.WAF)
		}
	}
	s, conf := ev.score()
	if conf == "" || (conf != confLow && s < threshold) {
		return nil
	}
	if sharedError {
		conf = confLow
	}
	return &BypassResult{
		IP: ip, Port: port, sharedError: sharedError, Source: source, Confidence: conf,
		StatusCode: p.Status, OverallScore: s, Similarity: 100 * ev.Content,
		HeaderMatch: 100 * ev.Headers, CertValid: ev.Cert.Match, CertOriginCA: ev.Cert.OriginCA,
	}
}

// isTLSPort returns true if the port typically uses TLS.
func isTLSPort(port int) bool {
	return port == 443 || port == 8443 || port == 9443
}
