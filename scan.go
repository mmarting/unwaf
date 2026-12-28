package main

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

func isPortOpen(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if waitRateLimit(ctx) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := tcpDial(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// findWebServers returns the candidates with any of the usual web ports open.
func findWebServers(ctx context.Context, cands []Candidate, opts *processOptions, label string) []webServerResult {
	var found []webServerResult
	var mu sync.Mutex
	bar := newProgressBar(len(cands), label)
	parallel(ctx, len(cands), opts.workers, func(i int) {
		var open []int
		ports := webPorts
		if cands[i].CertPort != 0 {
			ports = []int{cands[i].CertPort}
		}
		for _, port := range ports {
			if isPortOpen(ctx, cands[i].IP, port, opts.portTimeout) {
				open = append(open, port)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(open) > 0 {
			found = append(found, webServerResult{Candidate: cands[i], Ports: open})
		}
		bar.Increment()
	})
	bar.Finish()
	return found
}

// expandToNeighborhood expands confirmed IPs to their /24 subnets.
func expandToNeighborhood(ips []string) []string {
	subnets := make(map[string]bool)
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		ipv4 := parsed.To4()
		if ipv4 == nil {
			continue // skip IPv6 for neighbor scanning
		}
		subnet := fmt.Sprintf("%d.%d.%d.0/24", ipv4[0], ipv4[1], ipv4[2])
		subnets[subnet] = true
	}

	var neighbors []string
	existingIPs := make(map[string]bool)
	for _, ip := range ips {
		existingIPs[ip] = true
	}

	for subnet := range subnets {
		expanded, err := expandIPRange(subnet)
		if err != nil {
			continue
		}
		for _, ip := range expanded {
			if !existingIPs[ip] && !isWAFIP(ip) && !isPrivateIP(ip) && !exclusions.ip(ip) {
				neighbors = append(neighbors, ip)
			}
		}
	}
	return neighbors
}
