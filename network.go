package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Subdomains commonly pointing to origin (not behind WAF)
var originSubdomains = []string{
	"mail", "webmail", "smtp", "pop", "imap",
	"ftp", "sftp",
	"cpanel", "whm", "plesk", "webmin",
	"direct", "origin", "origin-www", "direct-connect",
	"dev", "staging", "stage", "test", "qa", "uat",
	"api", "backend", "admin", "panel",
	"old", "legacy", "backup", "bak",
	"ns1", "ns2", "dns",
	"vpn", "remote", "gateway",
	"mx", "mx1", "mx2", "mailgw",
	"autodiscover", "autoconfig",
	"portal", "intranet", "internal",
}

// Ports to check for web servers
var webPorts = []int{80, 443, 8080, 8443, 8000, 8008, 8888, 9443}

// extractMainDomain returns the registered domain: example.co.uk for
// www.example.co.uk. Looking for subdomains one level higher would search, and
// then connect to, servers of unrelated companies.
func extractMainDomain(domain string) string {
	if net.ParseIP(domain) != nil {
		return domain
	}
	if main, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domain)); err == nil {
		return main
	}
	return domain
}

// sanitizeDomain strips scheme, port, path, trailing slashes from user input.
func sanitizeDomain(input string) string {
	d := strings.TrimSpace(input)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexAny(d, "/?#"); idx != -1 {
		d = d[:idx]
	}
	if host, _, err := net.SplitHostPort(d); err == nil {
		d = host
	}
	d = strings.TrimRight(d, "./")
	return d
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// isPrivateIP tells whether an address cannot be a server on the internet.
func isPrivateIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return !a.IsGlobalUnicast() || a.IsPrivate() || sharedAddressSpace.Contains(a)
}

func expandIPRange(cidr string) ([]string, error) {
	var ips []string
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ones, bits := ipnet.Mask.Size()
	if bits-ones > 8 {
		return nil, fmt.Errorf("CIDR range /%d too large, skipping (max /24)", ones)
	}

	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); inc(ip) {
		ips = append(ips, ip.String())
	}

	if len(ips) <= 2 {
		return ips, nil
	}
	return ips[1 : len(ips)-1], nil
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func unique(items []string) []string {
	seen := make(map[string]bool)
	result := []string{}
	for _, item := range items {
		normalized := strings.TrimSpace(item)
		if normalized == "" {
			continue
		}
		if _, exists := seen[normalized]; !exists {
			seen[normalized] = true
			result = append(result, normalized)
		}
	}
	return result
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
