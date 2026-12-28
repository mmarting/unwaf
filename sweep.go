package main

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// A sweep starts from the domain alone and looks for the names worth checking:
// the ones that go through a WAF in the DNS while a server of the big clouds
// has a certificate for them. Nobody needs to know those names beforehand.

// sweepResult is what a sweep finds before connecting to anything.
type sweepResult struct {
	Hosts  map[string][]certHit // names behind a WAF and the servers with their certificate
	Behind []string             // every name behind a WAF
	Shared []sharedServer       // servers with a wildcard certificate
	Seen   int                  // names of the domain in the index and in extra
	Direct int                  // not behind a known WAF, so there is nothing to bypass
	Gone   int                  // no longer in the DNS
	Lost   int                  // the DNS did not answer
	Left   int                  // excluded, or hosted by a third party
}

func (r sweepResult) names() []string { return mapKeys(r.Hosts) }

// certNames returns every name of domain in the index, itself included, with
// the servers that show a certificate for it. The servers whose certificate has
// a wildcard come apart, because it does not tell which names they host.
func certNames(ctx context.Context, files []string, domain string) (map[string][]certHit, []sharedServer, error) {
	found := map[string][]certHit{}
	var shared []sharedServer
	var mu sync.Mutex
	under := func(n string) bool { return n == domain || strings.HasSuffix(n, "."+domain) }
	_, above, _ := strings.Cut(domain, ".") // *.example.com covers app.example.com
	err := scanCertIndex(ctx, files, extractMainDomain(domain), func(ip string, port int, names []string) {
		var parents []string
		mu.Lock()
		defer mu.Unlock()
		for _, n := range unique(names) {
			if parent, ok := strings.CutPrefix(n, "*."); ok {
				if under(parent) || (parent == above && domain != extractMainDomain(domain)) {
					parents = append(parents, parent)
				}
			} else if under(n) && !strings.Contains(n, "*") {
				found[n] = append(found[n], certHit{IP: ip, Port: port, Name: n, Exact: true})
			}
		}
		if len(parents) > 0 && !isWAFIP(ip) && !exclusions.ip(ip) {
			sort.Strings(parents)
			shared = append(shared, sharedServer{IP: ip, Port: port, Parents: parents})
		}
	})
	for _, hits := range found {
		sortHits(hits)
	}
	return found, spreadShared(shared), err
}

// sweepLookup tells where a name points in the DNS.
type sweepLookup func(name string) (addrs []string, alias string, err error)

func sweepDNS(name string) ([]string, string, error) {
	addrs, err := resolveHost(name)
	if err != nil {
		return nil, "", err
	}
	return addrs, canonicalName(name), nil
}

// sweepDomain classifies the names of domain in the index, and the ones in
// extra, by where they point in the DNS.
func sweepDomain(ctx context.Context, files []string, domain string, extra []string, lookup sweepLookup) (sweepResult, error) {
	res := sweepResult{Hosts: map[string][]certHit{}}
	found, shared, err := certNames(ctx, files, strings.ToLower(domain))
	res.Shared = shared
	names := unique(append(mapKeys(found), extra...))
	res.Seen = len(names)
	var mu sync.Mutex
	parallel(ctx, len(names), dnsWorkers, func(i int) {
		name := names[i]
		var addrs []string
		var alias string
		var dnsErr error
		excluded := exclusions.host(name)
		if !excluded {
			addrs, alias, dnsErr = lookup(name)
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case excluded, thirdParty(alias) != "" && !includeThirdParty:
			res.Left++
		case dnsErr != nil && isNotFound(dnsErr):
			res.Gone++
		case dnsErr != nil:
			res.Lost++
		case !behindEdge(addrs, alias):
			res.Direct++
		default:
			res.Behind = append(res.Behind, name)
			var hits []certHit
			for _, h := range found[name] {
				if !isWAFIP(h.IP) && !exclusions.ip(h.IP) {
					hits = append(hits, h)
				}
			}
			if len(hits) > 0 {
				res.Hosts[name] = hits
			}
		}
	})
	sort.Strings(res.Behind)
	if err == nil {
		err = ctx.Err()
	}
	return res, err
}

func behindEdge(addrs []string, alias string) bool {
	if edgeOf(alias) != "" {
		return true
	}
	for _, a := range addrs {
		if isWAFIP(a) {
			return true
		}
	}
	return false
}

// sweepAll sweeps the domains and returns the names to check, with their
// servers.
func sweepAll(ctx context.Context, domains []string, opts *processOptions) ([]string, map[string][]certHit, error) {
	files, oldest := certIndexFiles(opts.certDir)
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("--sweep needs the certificate lists: run unwaf --update-certs once")
	}
	updateEdgeRanges(ctx, serviceClient, opts.verbose)
	warnOldIndex(oldest)
	config, err := loadConfig(opts.configPath)
	if err != nil {
		config = &Config{}
	}
	hosts := map[string][]certHit{}
	var names []string
	for _, d := range domains {
		sectionHeader("Sweep of " + d)
		logInfo("Collecting names from public sources...")
		res, err := sweepDomain(ctx, files, d, passiveNames(ctx, d, opts.subdomainFile, config), sweepDNS)
		if err != nil {
			logWarn("Incomplete sweep: %v", err)
		}
		logInfo("%s: %d behind a WAF, %d not behind one, %d do not exist, %d left out.",
			count(res.Seen, "name"), len(res.Behind), res.Direct, res.Gone, res.Left)
		if res.Lost > 0 {
			logWarn("%s got no answer from the DNS. Try another resolver.", count(res.Lost, "name"))
		}
		logInfo("Names behind a WAF with their own certificate on another server: %d.", len(res.Hosts))
		addShared(ctx, &res, opts)
		for _, name := range opts.state.namesUnder(d) {
			if _, ok := res.Hosts[name]; !ok {
				res.Hosts[name] = nil // found by an earlier run: look at it again
			}
		}
		for _, n := range res.names() {
			if _, dup := hosts[n]; dup {
				continue
			}
			names = append(names, n)
			hosts[n] = res.Hosts[n]
			logFound("%-40s %s", n, hitsText(res.Hosts[n]))
		}
	}
	dnsLost.Store(0)
	return names, hosts, nil
}

// addShared looks for the names behind a WAF in the servers with a wildcard
// certificate. This is the only part of finding names that connects to them.
func addShared(ctx context.Context, res *sweepResult, opts *processOptions) {
	var names []string
	for _, n := range res.Behind {
		if slices.ContainsFunc(res.Shared, func(s sharedServer) bool { return s.covers(n) }) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return
	}
	logInfo("Servers with a wildcard certificate that covers them: %d.", len(res.Shared))
	if opts.listOnly || opts.sweepLimit <= 0 {
		logInfo("Not asking them which names they answer for.")
		return
	}
	servers := res.Shared
	if len(servers) > maxSharedServers {
		logWarn("Taking %d of those servers, the ones with different certificates first.", maxSharedServers)
		servers = servers[:maxSharedServers]
	}
	for n, hits := range matchShared(ctx, names, servers, opts.sweepLimit, res.Hosts, opts) {
		res.Hosts[n] = append(res.Hosts[n], hits...)
	}
}

func hitsText(hits []certHit) string {
	if len(hits) == 0 {
		return "from an earlier run"
	}
	var ips []string
	for _, h := range hits {
		ips = append(ips, h.IP)
	}
	ips = unique(ips)
	if len(ips) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(ips[:3], ", "), len(ips)-3)
	}
	return strings.Join(ips, ", ")
}

func warnOldIndex(oldest time.Time) {
	if age := time.Since(oldest); age > certIndexOld {
		logWarn("The certificate lists are %d days old, so some servers may have changed hands. Try --update-certs.", int(age.Hours()/24))
	}
}

// listSwept is processDomain for --list-only after a sweep: the servers are
// known, so nothing has to be asked to the site.
func listSwept(_ context.Context, domain string, opts *processOptions) *JSONOutput {
	out := &JSONOutput{
		Version: version, Timestamp: time.Now().UTC().Format(time.RFC3339), Domain: domain,
		WAFDetected: true, Bypasses: []BypassResult{}, Sources: map[string]int{},
	}
	ips, ports := certCandidates(opts.hosts[domain], domain)
	for _, ip := range ips {
		out.Candidates = append(out.Candidates, Candidate{IP: ip, Source: certIndexSource, Name: domain, CertPort: ports[ip]})
	}
	out.CandidateIPs = len(ips)
	out.Sources[certIndexSource] = len(ips)
	printCandidates(out.Candidates, opts.jsonMode)
	return out
}

// printSweepSummary closes the output with one line per name.
func printSweepSummary(names []string, results map[string]*JSONOutput) {
	sectionHeader("Sweep Summary")
	if len(names) == 0 {
		logInfo("No name behind a WAF was found on another server.")
	}
	for _, n := range names {
		r := results[n]
		switch {
		case r == nil:
			logWarn("%-40s not checked", n)
		case len(r.Bypasses) > 0 && r.Bypasses[0].Confidence == confProven:
			logFound("%-40s bypass proven, %s", n, count(len(r.Bypasses), "server"))
		case len(r.Bypasses) > 0:
			logFound("%-40s possible bypass (%s confidence), %s", n, r.Bypasses[0].Confidence, count(len(r.Bypasses), "server"))
		default:
			logInfo("%-40s nothing found", n)
		}
	}
}
