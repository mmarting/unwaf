package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

const site = `<html><head><title>Example shop</title><link href="/css/site.css"><script src="/js/app.js"></script></head>
<body><h1>Welcome to the example shop</h1><p>We sell things that other people make, since 1999.</p><img src="/img/logo.png"></body></html>`

const other = `<html><head><title>Welcome to nginx!</title></head><body><p>If you see this page, the web server is successfully installed and working.</p></body></html>`

// fakeNet replaces the network: every address leads to a local test server and
// anything else is refused, so no test can reach the internet.
type fakeNet map[string]string

func (n fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	real, ok := n[addr]
	if !ok {
		return nil, fmt.Errorf("connection to %s refused", addr)
	}
	return (&net.Dialer{}).DialContext(ctx, network, real)
}

func (n fakeNet) add(addr string, h http.HandlerFunc, cert *tls.Certificate) func() {
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = nil
	if cert != nil {
		s.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		s.EnableHTTP2 = strings.HasPrefix(addr, "example.com")
		s.StartTLS()
	} else {
		s.Start()
	}
	n[addr] = s.Listener.Addr().String()
	return s.Close
}

func newCert(t *testing.T, issuerOU string, names ...string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		Subject:   pkix.Name{CommonName: "cert", OrganizationalUnit: []string{issuerOU}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// trusted makes the service client accept a certificate.
func trusted(c *tls.Certificate) *tls.Certificate {
	serviceRoots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
	return c
}

func attack(r *http.Request) bool {
	v := r.URL.Query().Get(probeParam)
	return strings.Contains(v, "<script") || strings.Contains(v, "UNION") || strings.Contains(v, "../")
}

func serve(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }
}

// originHandler only gives the site away when it is asked for by name.
func originHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	w.Header().Set("X-Varnish", "12345")
	if r.Host != "example.com" || (r.TLS != nil && r.TLS.ServerName != "example.com") {
		io.WriteString(w, other)
		return
	}
	io.WriteString(w, site)
}

func edgeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "cloudflare")
	w.Header().Set("Cf-Ray", "abc")
	if attack(r) {
		w.WriteHeader(403)
		io.WriteString(w, "<title>Attention Required! | Cloudflare</title>")
		return
	}
	io.WriteString(w, strings.Replace(site, "</body>", `<script src="/cdn-cgi/challenge-platform/x.js"></script></body>`, 1))
}

func setup(t *testing.T, n fakeNet) (*reference, *processOptions) {
	t.Helper()
	silent = true
	oldDial, oldClient, oldService := tcpDial, appHTTPClient, serviceClient
	serviceRoots = x509.NewCertPool()
	tcpDial = n.dial
	appHTTPClient = newHTTPClient(3*time.Second, tcpDial)
	serviceClient = newServiceClient(3*time.Second, tcpDial)
	t.Cleanup(func() { tcpDial, appHTTPClient, serviceClient, serviceRoots = oldDial, oldClient, oldService, nil })
	t.Cleanup(n.add("example.com:443", edgeHandler, newCert(t, "Edge", "example.com")))
	p, err := fetchPage(context.Background(), appHTTPClient, "https://example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	return &reference{Domain: "example.com", WAF: wafFromHeaders(p.Header), Page: p},
		&processOptions{threshold: 60, timeout: 3 * time.Second, portTimeout: time.Second, workers: 4}
}

func TestVerifyCandidate(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	if ref.WAF != "Cloudflare" {
		t.Fatalf("WAF = %q", ref.WAF)
	}
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, 301) }
	}
	originCA := newCert(t, "CloudFlare Origin Certificate Authority", "example.com", "*.example.com")
	foreign := newCert(t, "Other", "other.test")
	cases := []struct {
		name, ip string
		port     int
		handler  http.HandlerFunc
		cert     *tls.Certificate
		want     string // confidence, "" when it must be discarded
	}{
		{"origin with an Origin CA certificate, Varnish and virtual hosts", "203.0.113.1", 443, originHandler, originCA, confHigh},
		{"origin on plain HTTP", "203.0.113.2", 80, originHandler, nil, confHigh},
		{"origin on another port", "203.0.113.3", 8443, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "example.com:8443" {
				io.WriteString(w, site)
			}
		}, originCA, confHigh},
		{"origin over IPv6", "2001:db8::1", 443, originHandler, originCA, confHigh},
		{"another site", "203.0.113.5", 443, serve(other), foreign, ""},
		{"empty page", "203.0.113.6", 80, serve(""), nil, ""},
		{"server that redirects to the public site", "203.0.113.7", 80, redirect("https://example.com/"), nil, ""},
		{"server that redirects elsewhere", "203.0.113.8", 80, redirect("https://other.test/"), nil, ""},
		{"another door of the same WAF", "203.0.113.9", 443, edgeHandler, originCA, ""},
		{"server down", "203.0.113.10", 443, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }, originCA, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer n.add(net.JoinHostPort(c.ip, fmt.Sprint(c.port)), c.handler, c.cert)()
			got := verifyCandidate(context.Background(), ref, c.ip, c.port, "test", 60, opts.timeout)
			switch {
			case c.want == "" && got != nil:
				t.Fatalf("not discarded: %+v", *got)
			case c.want != "" && got == nil:
				t.Fatal("discarded")
			case got != nil && got.Confidence != c.want:
				t.Fatalf("confidence %q, want %q (%+v)", got.Confidence, c.want, *got)
			case got != nil && c.cert == originCA && !got.CertOriginCA:
				t.Fatal("Origin CA certificate not recognized")
			}
		})
	}
}

// A redirect from HTTP to HTTPS must be followed on the candidate itself.
func TestRedirectStaysOnCandidate(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	defer n.add("203.0.113.1:80", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+"/", 301)
	}, nil)()
	defer n.add("203.0.113.1:443", originHandler, newCert(t, "CA", "example.com"))()
	if got := verifyCandidate(context.Background(), ref, "203.0.113.1", 80, "test", 60, opts.timeout); got == nil || got.Confidence != confHigh {
		t.Fatalf("got %+v", got)
	}
}

// Without the real page, only a certificate for the domain is worth reporting.
func TestBlockedReference(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	ref.Page = nil
	defer n.add("203.0.113.1:443", originHandler, newCert(t, "CA", "example.com"))()
	defer n.add("203.0.113.2:443", serve(other), newCert(t, "CA", "other.test"))()
	if got := verifyCandidate(context.Background(), ref, "203.0.113.1", 443, "test", 60, opts.timeout); got == nil || got.Confidence != confLow {
		t.Fatalf("got %+v", got)
	}
	if got := verifyCandidate(context.Background(), ref, "203.0.113.2", 443, "test", 60, opts.timeout); got != nil {
		t.Fatalf("got %+v", got)
	}
	// A balancer with the certificate of the site that only redirects to it.
	defer n.add("203.0.113.3:443", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", 301)
	}, newCert(t, "CA", "example.com"))()
	if got := verifyCandidate(context.Background(), ref, "203.0.113.3", 443, "test", 60, opts.timeout); got != nil {
		t.Fatalf("redirect reported as the origin: %+v", got)
	}
}

func TestProve(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	defer n.add("203.0.113.1:443", originHandler, newCert(t, "CA", "example.com"))()
	defer n.add("203.0.113.2:443", func(w http.ResponseWriter, r *http.Request) {
		if attack(r) {
			w.WriteHeader(403)
			return
		}
		originHandler(w, r)
	}, newCert(t, "CA", "example.com"))()
	results := []BypassResult{{IP: "203.0.113.1", Port: 443, Confidence: confHigh}, {IP: "203.0.113.2", Port: 443, Confidence: confHigh}}
	proveAll(context.Background(), ref, "https://example.com", results, opts)
	if p := results[0].Proof; p == nil || p.WAFStatus != 403 || p.OriginStatus != 200 || results[0].Confidence != confProven {
		t.Fatalf("not proven: %+v", results[0])
	}
	if results[1].Proof != nil {
		t.Fatal("an origin with its own filter was reported as proven")
	}
}

func TestProveNeedsABlockingWAF(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	defer n.add("example.com:443", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "abc")
		io.WriteString(w, site)
	}, newCert(t, "Edge", "example.com"))()
	appHTTPClient = newHTTPClient(3*time.Second, tcpDial)
	defer n.add("203.0.113.1:443", originHandler, newCert(t, "CA", "example.com"))()
	results := []BypassResult{{IP: "203.0.113.1", Port: 443, Confidence: confHigh}}
	note := proveAll(context.Background(), ref, "https://example.com", results, opts)
	if results[0].Proof != nil || !strings.Contains(note, "did not block") {
		t.Fatalf("proof %+v, note %q", results[0].Proof, note)
	}
}

func TestComparePages(t *testing.T) {
	parse := func(s string) *page { return parsePage(strings.NewReader(s), 200, http.Header{}) }
	if _, ok := comparePages(parse(""), parse("")); ok {
		t.Error("two empty pages cannot be compared")
	}
	if s, ok := comparePages(parse(site), parse(site)); !ok || s != 1 {
		t.Errorf("same page: %v %v", s, ok)
	}
	if s, _ := comparePages(parse(site), parse(other)); s > 0.2 {
		t.Errorf("different pages: %v", s)
	}
	app := func(title, js string) string {
		return `<title>` + title + `</title><div id="root"></div><script src="/static/main.` + js + `.js"></script><link href="/static/main.` + js + `.css">`
	}
	if s, ok := comparePages(parse(app("App", "a1")), parse(app("App", "a1"))); !ok || s != 1 {
		t.Errorf("same single-page app: %v %v", s, ok)
	}
	if s, _ := comparePages(parse(app("App", "a1")), parse(app("Other", "b2"))); s > 0.2 {
		t.Errorf("different single-page apps: %v", s)
	}
}

func TestExtractMainDomain(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "www.example.com": "example.com", "a.b.example.com": "example.com",
		"www.example.co.uk": "example.co.uk", "shop.example.com.es": "example.com.es",
		"my-app.github.io": "my-app.github.io", "203.0.113.1": "203.0.113.1",
	} {
		if got := extractMainDomain(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func TestIsPrivateIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.0.0.1": true, "100.64.0.1": true, "0.0.0.0": true, "127.0.0.1": true, "::1": true, "fe80::1": true,
		"fd00::1": true, "::ffff:10.0.0.1": true, "8.8.8.8": false, "2606:4700::1": false,
	} {
		if got := isPrivateIP(ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestWAFFromHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("X-Varnish", "1")
	if got := wafFromHeaders(h); got != "" {
		t.Errorf("Varnish reported as %q", got)
	}
	h.Set("X-Vercel-Id", "x")
	h.Set("Cf-Ray", "x")
	for i := 0; i < 20; i++ {
		if got := wafFromHeaders(h); got != "Cloudflare" {
			t.Fatalf("got %q", got)
		}
	}
	h.Del("Cf-Ray")
	if behindSameWAF(h, "Cloudflare") {
		t.Error("an origin hosted on Vercel is not behind Cloudflare")
	}
}

func TestProxy(t *testing.T) {
	for _, bad := range []string{"127.0.0.1:8080", "ftp://127.0.0.1:21", "http://"} {
		if _, err := newDialer(time.Second, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	target := httptest.NewServer(serve("through the proxy"))
	defer target.Close()
	var asked string
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Method + " " + r.Host
		up, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { io.Copy(up, c); up.Close() }()
		io.Copy(c, up)
		c.Close()
	}))
	defer px.Close()
	dial, err := newDialer(2*time.Second, px.URL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := fetchPage(context.Background(), newHTTPClient(2*time.Second, dial), "http://example.com/", 0)
	if err != nil || p.Words["proxy"] != 1 || asked != "CONNECT example.com:80" {
		t.Fatalf("page %+v, err %v, asked %q", p, err, asked)
	}
}

func TestExtraHeaders(t *testing.T) {
	n := fakeNet{}
	setup(t, n)
	defer func() { extraHeaders = nil }()
	for _, bad := range []string{"no colon", ": empty", "Bad Name: x", "X: a\nb"} {
		if extraHeaders.Set(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := extraHeaders.Set("X-Bug-Bounty: someone"); err != nil {
		t.Fatal(err)
	}
	var got string
	defer n.add("203.0.113.1:80", func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Bug-Bounty") }, nil)()
	client, done := newPinnedClient(time.Second, "example.com", "203.0.113.1")
	defer done()
	if _, err := fetchPage(context.Background(), client, "http://example.com/", 0); err != nil || got != "someone" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestRateLimitCountsConnections(t *testing.T) {
	setup(t, fakeNet{})
	rateLimiter = rate.NewLimiter(20, 1)
	defer func() { rateLimiter = nil }()
	start := time.Now()
	for i := 0; i < 11; i++ {
		isPortOpen(context.Background(), "203.0.113.1", 80, time.Second)
	}
	if d := time.Since(start); d < 450*time.Millisecond {
		t.Fatalf("11 connections in %v with a limit of 20 per second", d)
	}
}

func TestExclusions(t *testing.T) {
	e := &exclusionList{ips: map[string]bool{}}
	if err := e.Set("*dev*.example.com, help.example.com,192.0.2.0/24,2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"dev.example.com": true, "my-dev2.example.com": true, "HELP.example.com.": true,
		"www.example.com": false, "help.example.org": false,
	} {
		if e.host(name) != want {
			t.Errorf("%s: got %v", name, !want)
		}
	}
	e.addIP("198.51.100.7")
	for ip, want := range map[string]bool{"192.0.2.9": true, "2001:db8::1": true, "198.51.100.7": true, "198.51.100.8": false} {
		if e.ip(ip) != want {
			t.Errorf("%s: got %v", ip, !want)
		}
	}
	if e.Set("https://example.com/") == nil {
		t.Error("a URL is not a valid exclusion")
	}
}

func TestThirdParty(t *testing.T) {
	for name, want := range map[string]string{
		"r.mailjet.com.": "Mailjet", "u123.wl.sendgrid.net": "SendGrid", "dnsdelegation.io": "Criteo",
		"lb-1.eu-west-1.elb.amazonaws.com": "", "notmailjet.com": "", "www.example.com": "", "": "",
	} {
		if got := thirdParty(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestArchivedPage(t *testing.T) {
	n := fakeNet{}
	setup(t, n)
	body := site
	defer n.add("web.archive.org:443", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/web/2099id_/https://example.com/" {
			w.Header().Set("X-Generator", "archive")
			io.WriteString(w, body)
		}
	}, trusted(newCert(t, "CA", "web.archive.org")))()
	p, err := archivedPage(context.Background(), "example.com")
	if err != nil || p.Title != "Example shop" || p.Header.Get("X-Generator") != "" {
		t.Fatalf("page %+v, err %v", p, err)
	}
	body = "<title>Just a moment...</title><p>Checking your browser before you access the site</p>"
	if _, err := archivedPage(context.Background(), "example.com"); err == nil {
		t.Fatal("an archived challenge page was accepted")
	}
}

func TestRetryDNS(t *testing.T) {
	calls := 0
	lost := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	if err := retryDNS(func(context.Context) error {
		if calls++; calls < 2 {
			return lost
		}
		return nil
	}); err != nil || calls != 2 || dnsLost.Load() != 0 {
		t.Fatalf("err %v, %d calls, %d lost", err, calls, dnsLost.Load())
	}
	calls = 0
	retryDNS(func(context.Context) error { calls++; return &net.DNSError{IsNotFound: true} })
	if calls != 1 || dnsLost.Load() != 0 {
		t.Fatalf("a name that does not exist was tried %d times", calls)
	}
	retryDNS(func(context.Context) error { return lost })
	if dnsLost.Swap(0) != 1 {
		t.Fatal("a lost lookup was not counted")
	}
}

func TestEdgeOf(t *testing.T) {
	for name, want := range map[string]string{
		"www.example.com.cdn.cloudflare.net.": "Cloudflare", "d123.cloudfront.net": "AWS CloudFront",
		"origin.example.com": "", "": "",
	} {
		if got := edgeOf(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// certList writes a list of the certificate index with the given lines.
func certList(t *testing.T, dir, name string, lines ...string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, name+".txt.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := gzip.NewWriter(f)
	io.WriteString(zw, strings.Join(lines, "\n")+"\n")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCertIndex(t *testing.T) {
	silent = true
	dir := t.TempDir()
	certList(t, dir, "amazon",
		"203.0.113.10:443 -- [*.example.com example.com]",
		"203.0.113.11:443 -- [Shop.Example.com other.test]",
		"203.0.113.12:443 -- [example.com.other.test notexample.com]",
		"203.0.113.13:443 -- [*.other.test",
		"]",
		"203.0.113.14:443 -- [mail.example.com]",
		"104.16.0.1:443 -- [shop.example.com]")
	certList(t, dir, "google", "203.0.113.20:8443 -- [shop.example.com]", "203.0.113.10:443 -- [*.example.com]")

	search := func(domain string) ([]string, map[string]int, error) {
		files, _ := certIndexFiles(dir)
		hits, err := searchCertIndex(context.Background(), files, domain)
		ips, ports := certCandidates(hits, domain)
		return ips, ports, err
	}
	ips, ports, err := search("shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := "203.0.113.11 203.0.113.20 203.0.113.10"; strings.Join(ips, " ") != want {
		t.Errorf("got %v, want %s: the exact names go first, Cloudflare's own address never", ips, want)
	}
	if ports["203.0.113.20"] != 8443 {
		t.Errorf("ports %v", ports)
	}
	if ips, _, _ := search("example.com"); strings.Join(ips, " ") != "203.0.113.10" {
		t.Errorf("the wildcard does not cover example.com, only its own entry does: %v", ips)
	}
	os.WriteFile(filepath.Join(dir, "broken.txt.gz"), []byte("not a list"), 0o644)
	if ips, _, err := search("shop.example.com"); err == nil || len(ips) != 3 {
		t.Errorf("a broken list must be reported without losing the others: %v, %v", ips, err)
	}
}

func TestDropReassigned(t *testing.T) {
	n := fakeNet{}
	_, opts := setup(t, n)
	asked := false
	defer n.add("203.0.113.1:443", originHandler, newCert(t, "CA", "example.com"))()
	defer n.add("203.0.113.2:443", func(w http.ResponseWriter, r *http.Request) { asked = true }, newCert(t, "CA", "other.test"))()
	cands := []Candidate{
		{IP: "203.0.113.1", CertPort: 443}, {IP: "203.0.113.2", CertPort: 443},
		{IP: "203.0.113.3", CertPort: 443}, {IP: "203.0.113.2"},
	}
	kept := dropReassigned(context.Background(), cands, "example.com", opts)
	if len(kept) != 3 || kept[0].IP != "203.0.113.1" || kept[1].IP != "203.0.113.3" || kept[2].CertPort != 0 {
		t.Fatalf("kept %+v", kept)
	}
	if asked {
		t.Fatal("a server of someone else got a web request")
	}
	servers := findWebServers(context.Background(), kept[:2], opts, "")
	if len(servers) != 1 || len(servers[0].Ports) != 1 {
		t.Fatalf("servers %+v", servers)
	}
}

func TestDownloadCertList(t *testing.T) {
	n := fakeNet{}
	setup(t, n)
	status, body, to := 200, "203.0.113.1:443 -- [example.com]\n10.0.0.1:443 -- [example.com]\n203.0.113.2:99999 -- [example.com]\n", ""
	handler := func(w http.ResponseWriter, r *http.Request) {
		if to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		w.Header().Set("Last-Modified", "Sun, 06 Dec 2026 23:46:06 GMT")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
	defer n.add("lists.test:443", handler, trusted(newCert(t, "CA", "lists.test")))()
	defer n.add("fake.test:443", handler, newCert(t, "CA", "fake.test"))()
	defer n.add("lists.test:80", serve(body), nil)()
	dir := t.TempDir()
	get := func(host string) error {
		_, err := downloadCertList(context.Background(), serviceClient, "https://"+host+"/x", filepath.Join(dir, "x.txt.gz"))
		return err
	}
	if err := get("lists.test"); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		files, oldest := certIndexFiles(dir)
		if len(files) != 1 || oldest.UTC().Format("2006-01-02") != "2026-12-06" {
			t.Fatalf("%s: files %v, date %v", when, files, oldest)
		}
		// Neither the private address nor the impossible port count.
		if hits, err := searchCertIndex(context.Background(), files, "example.com"); err != nil || len(hits) != 1 || hits[0].IP != "203.0.113.1" {
			t.Fatalf("%s: hits %v, %v", when, hits, err)
		}
	}
	check("first download")
	if get("fake.test") == nil {
		t.Fatal("took a list from a server with a certificate that nobody vouches for")
	}
	if _, err := appHTTPClient.Get("https://fake.test/"); err != nil {
		t.Fatalf("the candidates may have any certificate: %v", err)
	}
	to = "http://lists.test/x"
	if get("lists.test") == nil {
		t.Fatal("followed a redirect to plain HTTP")
	}
	to, status = "", 500
	if get("lists.test") == nil {
		t.Fatal("an error of the server was taken as a list")
	}
	status, body = 200, "<html><title>This domain is for sale</title></html>\n"
	if get("lists.test") == nil {
		t.Fatal("a web page was taken as a list")
	}
	check("after the failed ones")
}

func TestBackupIndex(t *testing.T) {
	n := fakeNet{}
	setup(t, n)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, text := range map[string]string{
		"cloud-main/README.md": "hello",
		"cloud-main/ssl/ssl0000.csv": "IP Address,Common Name,Organization,Country,Locality,Province,Subject Alternative DNS Name,Subject Alternative IP address,Self-signed\n" +
			`"203.0.113.1","App.example.com","","","","","app.example.com|*.example.com","","false"` + "\n" +
			`"203.0.113.2","kube-apiserver","","","","","kubernetes|bad name.example.com","","false"` + "\n",
	} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(text)), ModTime: time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)})
		io.WriteString(tw, text)
	}
	tw.Close()
	zw.Close()
	defer n.add("codeload.github.com:443", serve(b.String()), trusted(newCert(t, "CA", "codeload.github.com")))()
	// Nothing answers for the first source.
	dir := t.TempDir()
	if err := updateCertIndex(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	files, date := certIndexFiles(dir)
	hits, err := searchCertIndex(context.Background(), files, "app.example.com")
	if err != nil || len(hits) != 1 || hits[0].IP != "203.0.113.1" || !hits[0].Exact || date.UTC().Day() != 23 {
		t.Fatalf("hits %v, %v, date %v", hits, err, date)
	}
	// The first source is back: the second one stays only while the lists are old.
	age := 90 * 24 * time.Hour
	defer n.add("kaeferjaeger.gay:443", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", time.Now().Add(-age).UTC().Format(http.TimeFormat))
		io.WriteString(w, "203.0.113.3:443 -- [app.example.com]\n")
	}, trusted(newCert(t, "CA", "kaeferjaeger.gay")))()
	for want := 6; want >= 5; want-- {
		if err := updateCertIndex(context.Background(), dir); err != nil {
			t.Fatal(err)
		}
		if files, _ := certIndexFiles(dir); len(files) != want {
			t.Fatalf("lists of %v ago: %d files, want %d", age, len(files), want)
		}
		age = time.Hour
	}
}

// Sites that refuse unknown parameters can only be proven with a header.
func TestProveInHeader(t *testing.T) {
	n := fakeNet{}
	ref, opts := setup(t, n)
	strict := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" {
				w.WriteHeader(403)
				return
			}
			next(w, r)
		}
	}
	defer n.add("example.com:443", strict(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get(probeHeader), "<script") {
			w.WriteHeader(403)
			return
		}
		edgeHandler(w, r)
	}), newCert(t, "Edge", "example.com"))()
	appHTTPClient = newHTTPClient(3*time.Second, tcpDial)
	defer n.add("203.0.113.1:443", strict(originHandler), newCert(t, "CA", "example.com"))()
	results := []BypassResult{{IP: "203.0.113.1", Port: 443, Confidence: confHigh}}
	proveAll(context.Background(), ref, "https://example.com", results, opts)
	if p := results[0].Proof; p == nil || !strings.Contains(p.Request, probeHeader) || p.WAFStatus != 403 {
		t.Fatalf("proof %+v", p)
	}
}

func TestEdgeRanges(t *testing.T) {
	for ip, want := range map[string]bool{
		"104.18.0.10": true, "2606:4700::1": true, "13.32.0.1": true, "::ffff:104.18.0.10": true,
		"18.168.10.1": false, // AWS London, not CloudFront: v3 dropped it
		"3.5.140.2":   false, "203.0.113.1": false, "nonsense": false,
	} {
		if got := isWAFIP(ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestUpdateEdgeRanges(t *testing.T) {
	n := fakeNet{}
	setup(t, n)
	old := map[string][]netip.Prefix{}
	for k, v := range edgeRanges {
		old[k] = v
	}
	defer func() { edgeRanges = old }()
	aws := `{"prefixes":[{"ip_prefix":"198.51.100.0/24","service":"EC2"}`
	for i := range 40 {
		aws += fmt.Sprintf(`,{"ip_prefix":"203.0.%d.0/24","service":"CLOUDFRONT"}`, i)
	}
	defer n.add("ip-ranges.amazonaws.com:443", serve(aws+`],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8::/32","service":"CLOUDFRONT"}]}`), trusted(newCert(t, "CA", "ip-ranges.amazonaws.com")))()
	defer n.add("api.fastly.com:443", serve(`{"addresses":[]}`), trusted(newCert(t, "CA", "api.fastly.com")))()
	updateEdgeRanges(context.Background(), serviceClient, false)
	for ip, want := range map[string]bool{
		"203.0.7.1": true, "2001:db8::1": true, "198.51.100.1": false,
		"13.32.0.1":   false, // replaced
		"151.101.1.1": true,  // an empty list changes nothing
		"104.18.0.10": true,  // neither does one that cannot be downloaded
	} {
		if got := isWAFIP(ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestSweep(t *testing.T) {
	silent = true
	dir := t.TempDir()
	certList(t, dir, "amazon",
		"203.0.113.1:443 -- [app.example.com]",
		"203.0.113.2:443 -- [App.example.com app.example.com *.example.com]",
		"104.16.0.1:443 -- [app.example.com edge.example.com]",
		"203.0.113.3:443 -- [open.example.com old.example.com slow.example.com help.example.com secret.example.com]",
		"203.0.113.4:443 -- [alias.example.com notexample.com example.com.other.test]")
	certList(t, dir, "google", "203.0.113.5:8443 -- [example.com]")
	dns := map[string]string{
		"app.example.com": "104.18.0.1", "edge.example.com": "104.18.0.1", "example.com": "104.18.0.1",
		"open.example.com": "198.51.100.1", "help.example.com": "104.18.0.1", "alias.example.com": "198.51.100.2",
	}
	alias := map[string]string{"help.example.com": "example.zendesk.com", "alias.example.com": "alias.example.com.cdn.cloudflare.net"}
	var mu sync.Mutex
	asked := map[string]bool{}
	lookup := func(name string) ([]string, string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked[name] = true
		if name == "slow.example.com" {
			return nil, "", &net.DNSError{Err: "timeout", IsTimeout: true}
		}
		if dns[name] == "" {
			return nil, "", &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		return []string{dns[name]}, alias[name], nil
	}
	old := exclusions
	defer func() { exclusions = old }()
	exclusions = &exclusionList{ips: map[string]bool{}}
	exclusions.Set("secret.example.com")

	files, _ := certIndexFiles(dir)
	res, err := sweepDomain(context.Background(), files, "Example.com", nil, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.names(), " "); got != "alias.example.com app.example.com example.com" {
		t.Errorf("names: %s", got)
	}
	if got := hitsText(res.Hosts["app.example.com"]); got != "203.0.113.1, 203.0.113.2" {
		t.Errorf("servers of app: %s", got)
	}
	if res.Seen != 9 || res.Direct != 1 || res.Gone != 1 || res.Lost != 1 || res.Left != 2 {
		t.Errorf("counts: %+v", res)
	}
	if asked["secret.example.com"] || asked["notexample.com"] {
		t.Error("looked up a name that is excluded or belongs to someone else")
	}

	// Asked for a subdomain, the rest of the company is left alone.
	res, _ = sweepDomain(context.Background(), files, "app.example.com", nil, lookup)
	if got := strings.Join(res.names(), " "); got != "app.example.com" {
		t.Errorf("sweep of a subdomain: %s", got)
	}
}

func TestCertCovers(t *testing.T) {
	cn := func(name string, sans ...string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: sans}
	}
	for i, c := range []struct {
		cert *x509.Certificate
		want bool
	}{
		{cn("", "shop.example.com"), true},
		{cn("", "*.example.com"), true},
		{cn("Shop.example.com"), true}, // old self-signed certificate
		{cn("*.example.com"), true},
		{cn("example.com"), false},
		{cn("evil.shop.example.com"), false},
		{cn("shop.example.com", "other.test"), false}, // the names decide when there are any
		{cn(""), false},
	} {
		if got := certCovers(c.cert, "shop.example.com"); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

// A login prompt looks the same on any server, so the certificate decides.
func TestBarePages(t *testing.T) {
	n := fakeNet{}
	_, opts := setup(t, n)
	login := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(realmHeader, `Basic realm="Example back office"`)
		w.WriteHeader(401)
		io.WriteString(w, "<title>401 Authorization Required</title><h1>401 Authorization Required</h1><hr>nginx/1.28.3")
	}
	defer n.add("example.com:443", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "abc")
		if attack(r) {
			w.WriteHeader(403)
			return
		}
		login(w, r)
	}, newCert(t, "Edge", "example.com"))()
	appHTTPClient = newHTTPClient(3*time.Second, tcpDial)
	p, err := fetchPage(context.Background(), appHTTPClient, "https://example.com", 0)
	if err != nil || !p.isAnswer() || !p.isBare() {
		t.Fatalf("page %+v, %v", p, err)
	}
	ref := &reference{Domain: "example.com", WAF: "Cloudflare", Page: p}
	defer n.add("203.0.113.1:443", login, newCert(t, "CA", "example.com"))()
	defer n.add("203.0.113.2:443", login, newCert(t, "CA", "other.test"))()
	defer n.add("203.0.113.3:443", originHandler, newCert(t, "CA", "example.com"))()
	defer n.add("203.0.113.4:80", login, nil)()
	verify := func(ip string, port int) *BypassResult {
		return verifyCandidate(context.Background(), ref, ip, port, "test", 60, opts.timeout)
	}
	if verify("203.0.113.2", 443) != nil || verify("203.0.113.3", 443) != nil || verify("203.0.113.4", 80) != nil {
		t.Error("the login prompt of another server, or another page, was taken as the origin")
	}
	got := verify("203.0.113.1", 443)
	if got == nil || !got.CertValid {
		t.Fatalf("got %+v", got)
	}
	results := []BypassResult{*got}
	proveAll(context.Background(), ref, "https://example.com", results, opts)
	if pr := results[0].Proof; pr == nil || pr.WAFStatus != 403 || pr.OriginStatus != 401 {
		t.Fatalf("proof %+v", pr)
	}
}
