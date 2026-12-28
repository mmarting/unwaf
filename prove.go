package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// probe is a request that most WAFs block. The value travels where no
// application reads it, on the home page, and only with GET: it shows whether
// the WAF is in the way without attacking anything.
type probe struct {
	Name  string
	Value string
}

var probes = []probe{
	{"xss", `<script>alert(1)</script>`},
	{"sqli", `1' UNION SELECT username,password FROM users-- -`},
	{"lfi", `../../../../../../etc/passwd`},
}

const (
	probeParam  = "unwaf_test"
	probeHeader = "X-Unwaf-Test"
)

// carrier is the part of the request where a test value travels.
type carrier string

// Some sites refuse parameters they do not know, so the header is there for
// when the query does not work.
const (
	inQuery  carrier = "query"
	inHeader carrier = "header"
)

func (c carrier) path(value string) string {
	if c == inHeader {
		return "/"
	}
	return probePath(value)
}

func (c carrier) headers(value string) [][2]string {
	if c == inHeader {
		return [][2]string{{probeHeader, value}}
	}
	return nil
}

// Proof is the result of sending the same request both ways.
type Proof struct {
	Probe        string `json:"probe"`
	Request      string `json:"request"`
	WAFStatus    int    `json:"waf_status"` // 0 when the WAF drops the connection
	OriginStatus int    `json:"origin_status"`
	PlainStatus  int    `json:"plain_status"` // the same request without the test text, through the WAF

	blocked blockedProbe
}

func probePath(value string) string {
	return "/?" + probeParam + "=" + url.QueryEscape(value)
}

// blockedProbe is a probe that the WAF refuses while it lets a plain request in.
type blockedProbe struct {
	probe
	Carrier     carrier
	WAFStatus   int
	PlainStatus int
}

func (b blockedProbe) String() string {
	s := "GET " + b.Carrier.path(b.Value)
	for _, h := range b.Carrier.headers(b.Value) {
		s += " with " + h[0] + ": " + h[1]
	}
	return s
}

// findBlockedProbes sends the probes to the public site and returns the ones
// the WAF refuses. An empty list means that nothing can be proven here.
func findBlockedProbes(ctx context.Context, client *http.Client, base string) ([]blockedProbe, error) {
	blocked, err := findBlockedIn(ctx, client, base, inQuery)
	if err != nil && ctx.Err() == nil {
		blocked, err = findBlockedIn(ctx, client, base, inHeader)
	}
	return blocked, err
}

func findBlockedIn(ctx context.Context, client *http.Client, base string, in carrier) ([]blockedProbe, error) {
	send := func(value string, retries int) (*page, error) {
		return fetchPage(ctx, client, base+in.path(value), retries, in.headers(value)...)
	}
	clean, err := send("hello", 1)
	if err != nil {
		return nil, err
	}
	if !clean.isAnswer() {
		return nil, fmt.Errorf("a plain request is refused too (status %d)", clean.Status)
	}
	var blocked []blockedProbe
	for _, pr := range probes {
		if ctx.Err() != nil {
			return blocked, ctx.Err()
		}
		p, err := send(pr.Value, 0)
		switch {
		case err != nil:
			// Some WAFs drop the connection. Make sure the site is still there.
			if again, err := send("hello", 1); err == nil && again.Status == clean.Status {
				blocked = append(blocked, blockedProbe{pr, in, 0, clean.Status})
			}
		case isBlockPage(p):
			blocked = append(blocked, blockedProbe{pr, in, p.Status, clean.Status})
		}
	}
	return blocked, nil
}

// proveBypass sends to ip the requests that the WAF refused. It returns the
// first one that gets the same page as a plain request, or nil.
func proveBypass(ctx context.Context, ref *reference, ip string, port int, blocked []blockedProbe, timeout time.Duration) *Proof {
	if len(blocked) == 0 {
		return nil
	}
	client, done := newPinnedClient(timeout, ref.Domain, ip)
	defer done()
	send := func(in carrier, value string, retries int) (*page, error) {
		return fetchPage(ctx, client, siteURL(ref.Domain, port, in.path(value)), retries, in.headers(value)...)
	}

	clean, err := send(blocked[0].Carrier, "hello", 1)
	if err != nil || !clean.isAnswer() {
		return nil
	}
	for _, b := range blocked {
		p, err := send(b.Carrier, b.Value, 0)
		if err != nil || p.Status != clean.Status || isBlockPage(p) || behindSameWAF(p.Header, ref.WAF) {
			continue
		}
		if same, ok := comparePages(clean, p); ok && same < 0.80 {
			continue
		}
		return &Proof{Probe: b.Name, Request: b.String(), WAFStatus: b.WAFStatus, OriginStatus: p.Status, PlainStatus: b.PlainStatus, blocked: b}
	}
	return nil
}
