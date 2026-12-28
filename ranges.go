package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// edgeRanges are the addresses of the WAFs and CDNs. An origin is never there,
// so candidates in them are dropped. A range that is too wide hides real
// origins: these come from the lists each provider publishes, and are replaced
// by the current ones at the start when they can be downloaded.
var edgeRanges = map[string][]netip.Prefix{
	"Cloudflare": prefixes(
		"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
		"131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
		"190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"),
	"AWS CloudFront": prefixes(
		"3.160.0.0/13", "3.168.0.0/14", "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
		"18.64.0.0/14", "18.154.0.0/15", "18.160.0.0/15", "18.164.0.0/15", "18.172.0.0/15", "18.238.0.0/15", "18.244.0.0/15",
		"52.84.0.0/15", "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/17", "54.239.128.0/18", "99.84.0.0/16",
		"108.138.0.0/15", "143.204.0.0/16", "205.251.192.0/19", "204.246.164.0/22", "2600:9000::/28"),
	"Fastly": prefixes(
		"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23", "103.245.224.0/24", "104.156.80.0/20",
		"140.248.64.0/18", "140.248.128.0/17", "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
		"172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16", "2a04:4e40::/32", "2a04:4e42::/31"),
	"Imperva": prefixes(
		"199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22", "185.11.124.0/22", "192.230.64.0/18",
		"45.64.64.0/22", "107.154.0.0/16", "45.60.0.0/16", "45.223.0.0/16", "131.125.128.0/17", "2a02:e980::/29"),
	// These two publish no list that can be downloaded.
	"Akamai": prefixes("23.0.0.0/12", "104.64.0.0/10", "2600:1400::/24", "2600:1480::/24"),
	"Sucuri": prefixes("192.88.134.0/23", "185.93.228.0/22"),
}

var edgeRangesMu sync.RWMutex

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// edgeRangeLists are the official lists and how to read each one.
var edgeRangeLists = []struct {
	Provider string
	URLs     []string
	Parse    func([]byte) []netip.Prefix
}{
	{"Cloudflare", []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}, func(b []byte) []netip.Prefix {
		return prefixes(strings.Fields(string(b))...)
	}},
	{"AWS CloudFront", []string{"https://ip-ranges.amazonaws.com/ip-ranges.json"}, parseAWSRanges},
	{"Fastly", []string{"https://api.fastly.com/public-ip-list"}, func(b []byte) []netip.Prefix {
		var l struct {
			V4 []string `json:"addresses"`
			V6 []string `json:"ipv6_addresses"`
		}
		json.Unmarshal(b, &l)
		return prefixes(append(l.V4, l.V6...)...)
	}},
}

func parseAWSRanges(b []byte) []netip.Prefix {
	type entry struct {
		V4      string `json:"ip_prefix"`
		V6      string `json:"ipv6_prefix"`
		Service string `json:"service"`
	}
	var l struct {
		V4 []entry `json:"prefixes"`
		V6 []entry `json:"ipv6_prefixes"`
	}
	json.Unmarshal(b, &l)
	var out []string
	for _, e := range append(l.V4, l.V6...) {
		if e.Service == "CLOUDFRONT" {
			out = append(out, e.V4+e.V6)
		}
	}
	return prefixes(out...)
}

// updateEdgeRanges replaces the built-in ranges by the current ones. A list
// that fails, or that comes suspiciously short, changes nothing.
func updateEdgeRanges(ctx context.Context, client *http.Client, verbose bool) {
	parallel(ctx, len(edgeRangeLists), len(edgeRangeLists), func(i int) {
		l := edgeRangeLists[i]
		var ranges []netip.Prefix
		for _, u := range l.URLs {
			b, err := fetchList(ctx, client, u)
			if err != nil {
				logVerbose(verbose, "%s ranges: %v. Using the built-in ones.", l.Provider, err)
				return
			}
			ranges = append(ranges, l.Parse(b)...)
		}
		edgeRangesMu.Lock()
		defer edgeRangesMu.Unlock()
		if len(ranges) < len(edgeRanges[l.Provider])/2 {
			logVerbose(verbose, "%s ranges: unexpected list. Using the built-in ones.", l.Provider)
			return
		}
		edgeRanges[l.Provider] = ranges
		logVerbose(verbose, "%s: %d ranges", l.Provider, len(ranges))
	})
}

func fetchList(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "unwaf/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// isWAFIP tells whether an address belongs to a WAF or CDN.
func isWAFIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	edgeRangesMu.RLock()
	defer edgeRangesMu.RUnlock()
	for _, list := range edgeRanges {
		for _, p := range list {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}
