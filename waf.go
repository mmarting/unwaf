package main

import (
	"context"
	"net/http"
	"strings"
)

// wafSignature lists the response headers and Server values of a WAF or CDN.
type wafSignature struct {
	Name    string
	Headers []string
	Server  []string
}

// wafSignatures is checked in order, so the same response always gives the same
// name. Caches such as Varnish are not here: they usually run on the origin.
var wafSignatures = []wafSignature{
	{"Cloudflare", []string{"cf-ray", "cf-cache-status", "cf-request-id"}, []string{"cloudflare"}},
	{"Akamai", []string{"x-akamai-transformed", "akamai-origin-hop"}, []string{"akamai"}},
	{"AWS CloudFront", []string{"x-amz-cf-id", "x-amz-cf-pop"}, nil},
	{"Fastly", []string{"x-fastly-request-id", "fastly-io-info"}, nil},
	{"Sucuri", []string{"x-sucuri-id", "x-sucuri-cache"}, []string{"sucuri"}},
	{"Imperva/Incapsula", []string{"x-iinfo"}, []string{"incapsula", "imperva"}},
	{"StackPath", []string{"x-sp-url", "x-sp-waf"}, nil},
	{"DDoS-Guard", nil, []string{"ddos-guard"}},
	{"ArvanCloud", []string{"ar-asg", "ar-poweredby"}, nil},
	{"Azure Front Door", []string{"x-azure-ref", "x-fd-healthprobe"}, nil},
	{"Google Cloud Armor", []string{"x-goog-bot-verification"}, nil},
	{"Fortinet FortiWeb", []string{"fortiwafsid"}, []string{"fortiweb"}},
	{"Barracuda", []string{"barra_counter_session"}, nil},
	{"F5 BIG-IP", []string{"x-wa-info", "x-cnection"}, nil},
	{"Radware", []string{"x-rdwr"}, nil},
	{"Vercel", []string{"x-vercel-id", "x-vercel-cache"}, nil},
	{"Netlify", []string{"x-nf-request-id"}, []string{"netlify"}},
}

func (s wafSignature) matches(h http.Header) bool {
	for _, name := range s.Headers {
		if h.Get(name) != "" {
			return true
		}
	}
	server := strings.ToLower(h.Get("Server"))
	for _, name := range s.Server {
		if strings.Contains(server, name) {
			return true
		}
	}
	return false
}

// wafFromHeaders names the WAF or CDN a response came through, or "".
func wafFromHeaders(h http.Header) string {
	for _, s := range wafSignatures {
		if s.matches(h) {
			return s.Name
		}
	}
	return ""
}

// behindSameWAF tells whether a candidate answered through the WAF of the site,
// so reaching it is not a bypass. An origin hosted on another platform still
// counts as one: the rules of the WAF in front do not apply there.
func behindSameWAF(h http.Header, waf string) bool {
	if waf == "" {
		return wafFromHeaders(h) != ""
	}
	for _, s := range wafSignatures {
		if s.Name == waf {
			return s.matches(h)
		}
	}
	return false
}

// detectWAF asks the public site and names the WAF in front of it, or "".
func detectWAF(ctx context.Context, domain string, client *http.Client) string {
	for _, u := range []string{"https://" + domain, "http://" + domain} {
		p, err := fetchPage(ctx, client, u, 0)
		if err != nil {
			continue
		}
		if name := wafFromHeaders(p.Header); name != "" {
			return name
		}
	}
	return ""
}
