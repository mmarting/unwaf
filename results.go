package main

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

// verifyWorkers is how many candidates are verified at the same time.
const verifyWorkers = 8

// maxProofs is how many results --prove looks at, best ones first.
const maxProofs = 5

func verifyAll(ctx context.Context, ref *reference, servers []webServerResult, opts *processOptions, label string) []BypassResult {
	var results []BypassResult
	var mu sync.Mutex
	bar := newProgressBar(len(servers), label)
	parallel(ctx, len(servers), verifyWorkers, func(i int) {
		for _, port := range servers[i].Ports {
			if r := verifyCandidate(ctx, ref, servers[i].IP, port, servers[i].Source, opts.threshold, opts.timeout); r != nil {
				mu.Lock()
				results = append(results, *r)
				mu.Unlock()
			}
		}
		bar.Increment()
	})
	bar.Finish()
	return results
}

var confidenceRank = map[string]int{confProven: 3, confHigh: 2, confMedium: 1, confLow: 0}

// bestResults sorts by confidence and score, and keeps one result per server.
func bestResults(results []BypassResult) []BypassResult {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if ra, rb := confidenceRank[a.Confidence], confidenceRank[b.Confidence]; ra != rb {
			return ra > rb
		}
		if a.OverallScore != b.OverallScore {
			return a.OverallScore > b.OverallScore
		}
		return a.IP < b.IP
	})
	seen := map[string]bool{}
	best := []BypassResult{}
	for _, r := range results {
		key := fmt.Sprintf("%s|%d", r.IP, r.Port)
		if !seen[key] {
			seen[key] = true
			best = append(best, r)
		}
	}
	return best
}

// proveAll tries to prove the results in place and returns a note about how it
// went, for the output.
func proveAll(ctx context.Context, ref *reference, base string, results []BypassResult, opts *processOptions) string {
	blocked, err := findBlockedProbes(ctx, appHTTPClient, base)
	if err != nil {
		logWarn("Nothing to prove: %v", err)
		return err.Error()
	}
	if len(blocked) == 0 {
		note := "the WAF did not block any test request, so reaching the origin skips nothing we can show"
		logWarn("%s.", note)
		return note
	}
	for _, b := range blocked {
		logInfo("The WAF blocks the %s test (%s).", b.Name, statusText(b.WAFStatus))
	}
	proven := 0
	for i := range results {
		if i == maxProofs || ctx.Err() != nil {
			break
		}
		r := &results[i]
		if r.sharedError {
			logInfo("%s:%d gives the same error to any name, so nothing can be proven there.", r.IP, r.Port)
			continue
		}
		r.Proof = proveBypass(ctx, ref, r.IP, r.Port, blocked, opts.timeout)
		if r.Proof != nil {
			r.Confidence = confProven
			proven++
			logFound("%s:%d serves it (%s).", r.IP, r.Port, statusText(r.Proof.OriginStatus))
		} else {
			logInfo("%s:%d refuses it too, or does not answer the same way.", r.IP, r.Port)
		}
	}
	return fmt.Sprintf("%d of %d checked servers accept a request that the WAF blocks", proven, min(len(results), maxProofs))
}

func statusText(status int) string {
	if status == 0 {
		return "connection dropped"
	}
	return fmt.Sprintf("HTTP %d", status)
}

func printCandidates(cands []Candidate, jsonMode bool) {
	if jsonMode {
		return
	}
	for _, c := range cands {
		if silent {
			fmt.Println(c.IP)
		} else {
			logInfo("%-16s %-14s %s", c.IP, c.Source, c.Name)
		}
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// printResults shows the results of a site. With a state file, tracked is true:
// gone has the servers that no longer answer, and the silent mode only gives
// what is new.
func printResults(domain string, results []BypassResult, gone []string, tracked, interrupted bool) {
	if silent {
		var ips []string
		for _, r := range results {
			if !tracked || r.New {
				ips = append(ips, r.IP)
			}
		}
		for _, ip := range unique(ips) {
			fmt.Println(ip)
		}
		return
	}
	sectionHeader("Results")
	for _, r := range results {
		fmt.Println()
		if r.Confidence == confProven {
			boldGreen.Println("  ✓ WAF BYPASS PROVEN")
		} else {
			boldGreen.Printf("  ✓ POSSIBLE WAF BYPASS (%s confidence)\n", r.Confidence)
		}
		logInfo("Origin:       %s port %d", r.IP, r.Port)
		if tracked && r.New {
			logInfo("Change:       new since the last run")
		}
		if p := r.Proof; p != nil {
			logInfo("Request:      %s", p.Request)
			logInfo("  via WAF:    %s", statusText(p.WAFStatus))
			logInfo("  to origin:  %s", statusText(p.OriginStatus))
		}
		logInfo("Score:        %.1f%% (content %.1f%%)", r.OverallScore, r.Similarity)
		if isTLSPort(r.Port) {
			ca := ""
			if r.CertOriginCA {
				ca = " (Cloudflare Origin CA)"
			}
			logInfo("Certificate:  valid for the domain: %s%s", yesNo(r.CertValid), ca)
		}
		logInfo("Status:       %d", r.StatusCode)
		logInfo("Source:       %s", r.Source)
		if r.ASN != "" {
			logInfo("ASN:          %s %s", r.ASN, r.ASNOrg)
		}
		logInfo("Verify:       curl -sk --resolve %s:%d:%s %s", domain, r.Port, r.IP, siteURL(domain, r.Port, "/"))
	}
	for _, ip := range gone {
		logInfo("%s no longer answers as the site.", ip)
	}
	switch {
	case interrupted:
		logWarn("Interrupted before the end: some candidates were not checked.")
	case len(results) == 0:
		boldRed.Println("  ✗ No origin found.")
		fmt.Println()
		logInfo("Suggestions:")
		logInfo("  • Pass the page with -s if the WAF did not let unwaf see it")
		logInfo("  • Add API keys for ViewDNS, SecurityTrails, Censys, Shodan, DNSDB")
		logInfo("  • Add your own subdomains (-sb) or IPs (-I)")
		logInfo("  • Search Shodan with the favicon hashes above")
	}
	fmt.Println()
}
