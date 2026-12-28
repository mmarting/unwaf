package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
)

var (
	// appHTTPClient talks to the site and to the candidates. It accepts any
	// certificate, because a server behind a WAF often has a self-signed one.
	appHTTPClient *http.Client
	// serviceClient talks to everything else: the APIs, which get the keys of the
	// user, and the lists that unwaf downloads. It checks the certificates.
	serviceClient *http.Client
	rateLimiter   *rate.Limiter

	serviceRoots *x509.CertPool // the ones of the system, except in the tests
)

// browserTransport routes HTTPS through HTTP/2 (with Chrome TLS fingerprint)
// and falls back to HTTP/1.1 when h2 is unavailable. Plain HTTP uses h1.
type browserTransport struct {
	h2 *http2.Transport
	h1 *http.Transport
}

func (t *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" {
		resp, err := t.h2.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		// h2 failed (server may not support it), fall back to h1
		return t.h1.RoundTrip(req)
	}
	return t.h1.RoundTrip(req)
}

// utlsDialTLS returns a dial function that establishes a TCP connection and
// performs a TLS handshake using uTLS with Chrome's fingerprint.
// When forceH1 is true, only http/1.1 is offered in ALPN (used for h1 fallback).
func utlsDialTLS(dial dialFunc, forceH1, verify bool) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		tcpConn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}

		config := &utls.Config{
			ServerName:         host,
			InsecureSkipVerify: !verify,
			RootCAs:            serviceRoots,
		}
		if forceH1 {
			config.NextProtos = []string{"http/1.1"}
		}

		tlsConn := utls.UClient(tcpConn, config, utls.HelloChrome_Auto)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			tcpConn.Close()
			return nil, err
		}

		return tlsConn, nil
	}
}

var errNoHTTP2 = errors.New("server does not speak HTTP/2")

// newTransport returns a transport with Chrome's TLS fingerprint on top of the
// given dial function: HTTP/2 first, HTTP/1.1 when the server lacks it.
func newTransport(dial dialFunc, verify bool) *browserTransport {
	h2Dial := utlsDialTLS(dial, false, verify)
	return &browserTransport{
		h2: &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				conn, err := h2Dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if uc, ok := conn.(*utls.UConn); ok && uc.ConnectionState().NegotiatedProtocol != "h2" {
					conn.Close()
					return nil, errNoHTTP2
				}
				return conn, nil
			},
		},
		h1: &http.Transport{
			DialContext:         dial,
			DialTLSContext:      utlsDialTLS(dial, true, verify),
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}

func newHTTPClient(timeout time.Duration, dial dialFunc) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: newTransport(dial, false),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// newServiceClient returns the client for everything that is not the site or a
// candidate. It never goes from HTTPS to plain HTTP.
func newServiceClient(timeout time.Duration, dial dialFunc) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: newTransport(dial, true),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("refusing a redirect to plain HTTP")
			}
			return nil
		},
	}
}

// newPinnedClient returns a client that reaches domain on ip whatever DNS says.
// Redirects are followed only between the domain and its www name, always on
// the same ip: following one anywhere else would end up at the public site and
// make any server that redirects to it look like the origin.
func newPinnedClient(timeout time.Duration, domain, ip string) (*http.Client, func()) {
	alt := "www." + domain
	if strings.HasPrefix(domain, "www.") {
		alt = strings.TrimPrefix(domain, "www.")
	}
	tr := newTransport(pinnedDialer(tcpDial, ip, domain, alt), false)
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := req.URL.Hostname()
			if len(via) >= 3 || (host != domain && host != alt) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	return client, func() {
		tr.h1.CloseIdleConnections()
		tr.h2.CloseIdleConnections()
	}
}

func waitRateLimit(ctx context.Context) error {
	if rateLimiter != nil {
		return rateLimiter.Wait(ctx)
	}
	return nil
}

// setBrowserHeaders sets request headers that mimic a real Chrome browser.
// The version is the one that utls.HelloChrome_Auto imitates.
func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="133", "Not_A Brand";v="24"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Cache-Control", "max-age=0")
}

// doWithRetry executes an HTTP request with retry on 429/5xx.
func doWithRetry(ctx context.Context, client *http.Client, req *http.Request, maxRetries int) (*http.Response, error) {
	var resp *http.Response
	var err error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := waitRateLimit(ctx); err != nil {
			return nil, err
		}

		// Clone the request for retry
		clonedReq := req.Clone(ctx)
		resp, err = client.Do(clonedReq)
		if err != nil {
			if attempt < maxRetries {
				backoff := time.Duration(math.Pow(2, float64(attempt))) * time.Second
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				continue
			}
			return nil, err
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			if attempt < maxRetries {
				resp.Body.Close()
				backoff := time.Duration(math.Pow(2, float64(attempt))) * time.Second
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				continue
			}
		}
		return resp, nil
	}
	return resp, err
}

// headerList holds the -H flags.
type headerList [][2]string

func (l *headerList) String() string { return "" }

func (l *headerList) Set(v string) error {
	name, value, ok := strings.Cut(v, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !ok || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
		return fmt.Errorf("use \"Name: value\"")
	}
	*l = append(*l, [2]string{name, value})
	return nil
}

// extraHeaders go in every request to the site and to the candidates, never to
// the services used for discovery. Bug bounty programs use them to tell
// researchers apart.
var extraHeaders headerList

func setExtraHeaders(req *http.Request) {
	for _, h := range extraHeaders {
		req.Header.Set(h[0], h[1])
	}
}

// The year and "id_" ask for the newest copy, as it was, without changes.
const archiveURL = "https://web.archive.org/web/2099id_"

// fetchPage requests a URL with the given client and parses the answer.
// retries applies to network errors, 429 and 5xx. more are headers for this
// request only.
func fetchPage(ctx context.Context, client *http.Client, urlStr string, retries int, more ...[2]string) (*page, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return nil, err
	}
	setBrowserHeaders(req)
	setExtraHeaders(req)
	for _, h := range more {
		req.Header.Set(h[0], h[1])
	}
	resp, err := doWithRetry(ctx, client, req, retries)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return parsePage(resp.Body, resp.StatusCode, resp.Header.Clone()), nil
}

// archivedPage returns the last copy of the home page in the Wayback Machine,
// for when the WAF does not let us see the real one.
func archivedPage(ctx context.Context, domain string) (*page, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", archiveURL+"/https://"+domain+"/", nil)
	if err != nil {
		return nil, err
	}
	setBrowserHeaders(req)
	client := &http.Client{Timeout: 3 * serviceClient.Timeout, Transport: serviceClient.Transport, CheckRedirect: serviceClient.CheckRedirect}
	resp, err := doWithRetry(ctx, client, req, 1)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Wayback Machine answered %d", resp.StatusCode)
	}
	// Its own headers say nothing about the site, except the type of the page.
	p := parsePage(resp.Body, http.StatusOK, http.Header{"Content-Type": resp.Header["Content-Type"]})
	p.Header = http.Header{}
	if isBlockPage(p) || (p.words < 5 && len(p.Assets) < 2) {
		return nil, fmt.Errorf("the archived copy is not useful")
	}
	return p, nil
}

func fetchRawBytes(ctx context.Context, urlStr string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return nil, 0, err
	}
	setBrowserHeaders(req)
	setExtraHeaders(req)

	resp, err := doWithRetry(ctx, appHTTPClient, req, 1)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}
