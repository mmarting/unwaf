package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// About half of the servers in the certificate lists show a wildcard, such as
// *.example.com, which does not tell what they host. A sweep takes the names
// that are behind a WAF and asks those servers which ones they answer for.

const (
	// maxSharedServers is how many servers with a wildcard are contacted for a
	// domain. Large companies have hundreds with the same certificate.
	maxSharedServers = 200
	// defaultSweepLimit is how many requests may go to them.
	defaultSweepLimit = 1000
	sharedWorkers     = 10
)

// sharedServer is a server with a certificate for any name under Parents.
type sharedServer struct {
	IP      string
	Port    int
	Parents []string
}

func (s sharedServer) covers(name string) bool {
	_, parent, _ := strings.Cut(name, ".")
	return slices.Contains(s.Parents, parent)
}

// spreadShared puts servers with different certificates first. The ones that
// share a certificate are often copies of the same balancer.
func spreadShared(servers []sharedServer) []sharedServer {
	sort.Slice(servers, func(a, b int) bool {
		if servers[a].IP != servers[b].IP {
			return servers[a].IP < servers[b].IP
		}
		return servers[a].Port < servers[b].Port
	})
	// The same server may be in the lists of two sources.
	servers = slices.CompactFunc(servers, func(a, b sharedServer) bool { return a.IP == b.IP && a.Port == b.Port })
	turn := map[string]int{}
	order := make([]int, len(servers))
	idx := make([]int, len(servers))
	for i, s := range servers {
		key := strings.Join(s.Parents, " ")
		order[i], idx[i] = turn[key], i
		turn[key]++
	}
	sort.SliceStable(idx, func(a, b int) bool { return order[idx[a]] < order[idx[b]] })
	out := make([]sharedServer, len(servers))
	for i, j := range idx {
		out[i] = servers[j]
	}
	return out
}

// matchShared finds which servers answer for which names, trying up to limit
// combinations. The ones already in known are skipped.
func matchShared(ctx context.Context, names []string, servers []sharedServer, limit int, known map[string][]certHit, opts *processOptions) map[string][]certHit {
	found := map[string][]certHit{}
	// Only the servers that still have the certificate: the rest are closed, or
	// belong to someone else by now.
	usable := make([]bool, len(servers))
	parallel(ctx, len(servers), opts.workers, func(i int) {
		s := servers[i]
		for _, n := range names {
			if s.covers(n) {
				cert, err := fetchCert(ctx, s.IP, n, s.Port, opts.portTimeout)
				usable[i] = err == nil && checkCert(cert, n).Match
				return
			}
		}
	})
	var open []sharedServer
	for i, s := range servers {
		if usable[i] {
			open = append(open, s)
		}
	}
	logInfo("Open and still with that certificate: %d of %d.", len(open), len(servers))
	if len(open) == 0 {
		return found
	}

	refs := make([]*reference, len(names))
	parallel(ctx, len(names), sharedWorkers, func(i int) {
		if !slices.ContainsFunc(open, func(s sharedServer) bool { return s.covers(names[i]) }) {
			return
		}
		if p, err := fetchPage(ctx, appHTTPClient, "https://"+names[i], 0); err == nil && p.isAnswer() {
			refs[i] = &reference{Domain: names[i], WAF: wafFromHeaders(p.Header), Page: p}
		}
	})
	type pair struct {
		server sharedServer
		ref    *reference
	}
	var pairs []pair
	seen := 0
	for _, r := range refs {
		if r != nil {
			seen++
		}
	}
	for _, s := range open {
		for _, r := range refs {
			if r != nil && s.covers(r.Domain) && !slices.ContainsFunc(known[r.Domain], func(h certHit) bool { return h.IP == s.IP }) {
				pairs = append(pairs, pair{s, r})
			}
		}
	}
	if len(pairs) > limit {
		logWarn("%d requests would be needed. Stopping at %d (--sweep-limit).", len(pairs), limit)
		pairs = pairs[:limit]
	}
	logInfo("Pages seen through the WAF: %d. Asking those servers for them with %s...", seen, count(len(pairs), "request"))

	var mu sync.Mutex
	bar := newProgressBar(len(pairs), "Matching")
	parallel(ctx, len(pairs), sharedWorkers, func(i int) {
		defer bar.Increment()
		s, ref := pairs[i].server, pairs[i].ref
		if !looksLikeSite(ctx, ref, s.IP, s.Port, opts.timeout) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_, parent, _ := strings.Cut(ref.Domain, ".")
		found[ref.Domain] = append(found[ref.Domain], certHit{IP: s.IP, Port: s.Port, Name: "*." + parent})
	})
	bar.Finish()
	for _, hits := range found {
		sortHits(hits)
	}
	return found
}

// looksLikeSite is a first look with one request. What passes is verified in
// full afterwards.
func looksLikeSite(ctx context.Context, ref *reference, ip string, port int, timeout time.Duration) bool {
	client, done := newPinnedClient(timeout, ref.Domain, ip)
	defer done()
	p, err := fetchPage(ctx, client, siteURL(ref.Domain, port, "/"), 0)
	if err != nil || behindSameWAF(p.Header, ref.WAF) {
		return false
	}
	if ref.Page.isBare() {
		return p.Status == ref.Page.Status && !answersAnyName(ctx, ref.Domain, ip, port, p, timeout)
	}
	same, ok := comparePages(ref.Page, p)
	return p.Status < 300 && ok && same >= 0.50
}

// realmHeader names the area that a login prompt protects.
const realmHeader = "Www-Authenticate"

// answersAnyName tells whether a server gives the same answer to a name that
// does not exist. Then an error page and a wildcard certificate do not show that
// it hosts the site.
func answersAnyName(ctx context.Context, domain, ip string, port int, p *page, timeout time.Duration) bool {
	b := make([]byte, 6)
	rand.Read(b)
	label := "unwaf-" + hex.EncodeToString(b)
	name := label + "." + domain
	if domain != extractMainDomain(domain) {
		_, parent, _ := strings.Cut(domain, ".")
		name = label + "." + parent
	}
	client, done := newPinnedClient(timeout, name, ip)
	defer done()
	c, err := fetchPage(ctx, client, siteURL(name, port, "/"), 1)
	if err != nil {
		return false
	}
	if c.Status != p.Status || c.Header.Get(realmHeader) != p.Header.Get(realmHeader) {
		return false
	}
	same, ok := comparePages(c, p)
	return !ok || same >= 0.80
}

// passiveNames collects the names of a domain from public sources, without
// connecting to any of its servers. A source that fails is reported and skipped.
func passiveNames(ctx context.Context, domain, customFile string, config *Config) []string {
	sources := []struct {
		name string
		run  func() ([]string, error)
	}{
		{"crt.sh", func() ([]string, error) { return namesFromCrtSh(ctx, domain) }},
		{"RapidDNS", func() ([]string, error) { return namesFromRapidDNS(ctx, domain) }},
		{"Wayback", func() ([]string, error) { return namesFromWayback(ctx, domain) }},
		{"HackerTarget", func() (names []string, err error) {
			hosts, err := hostsFromHackerTarget(ctx, domain)
			for _, h := range hosts {
				names = append(names, h[0])
			}
			return names, err
		}},
		{"OTX", func() (names []string, err error) {
			records, err := recordsFromOTX(ctx, domain, config.OTXAPIKey)
			for _, r := range records {
				names = append(names, r.Hostname)
			}
			return names, err
		}},
	}
	results := make([][]string, len(sources))
	errs := make([]error, len(sources))
	parallel(ctx, len(sources), len(sources), func(i int) { results[i], errs[i] = sources[i].run() })
	all := commonNames(domain, customFile)
	for i, s := range sources {
		if errs[i] != nil {
			logWarn("%s error: %v", s.name, errs[i])
		}
		all = append(all, results[i]...)
	}
	return cleanNames(all, domain)
}

// cleanNames keeps the valid names under domain, itself included.
func cleanNames(names []string, domain string) []string {
	var out []string
	for _, n := range names {
		n = strings.Trim(strings.ToLower(strings.TrimSpace(n)), ".")
		n = strings.TrimPrefix(n, "*.")
		if (n == domain || strings.HasSuffix(n, "."+domain)) && isHostname(n) {
			out = append(out, n)
		}
	}
	return unique(out)
}

func isHostname(n string) bool {
	if len(n) > 253 {
		return false
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
