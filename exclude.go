package main

import (
	"fmt"
	"net/netip"
	"path"
	"strings"
	"sync"
)

// exclusionList holds what must not be touched: the out-of-scope part of a
// bug bounty program or of a contract. Names can use * (dev*.example.com), and
// the servers behind an excluded name are excluded too.
type exclusionList struct {
	mu    sync.Mutex
	names []string
	nets  []netip.Prefix
	ips   map[string]bool
}

var exclusions = &exclusionList{ips: map[string]bool{}}

func (e *exclusionList) String() string { return "" }

// Set reads a comma-separated list of names, IPs and CIDR ranges.
func (e *exclusionList) Set(v string) error {
	for _, item := range strings.Split(v, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			e.nets = append(e.nets, p.Masked())
		} else if a, err := netip.ParseAddr(item); err == nil {
			e.nets = append(e.nets, netip.PrefixFrom(a, a.BitLen()))
		} else if _, err := path.Match(item, ""); err != nil || strings.ContainsAny(item, "/: ") {
			return fmt.Errorf("%q is not a name, an IP or a range", item)
		} else {
			e.names = append(e.names, item)
		}
	}
	return nil
}

func (e *exclusionList) host(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, p := range e.names {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

func (e *exclusionList) addIP(ip string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ips[ip] = true
}

func (e *exclusionList) ip(ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ips[ip] {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, n := range e.nets {
		if n.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// resolve looks up the excluded names that have no wildcard, so that their
// servers are left alone even when another source finds them.
func (e *exclusionList) resolve() {
	for _, n := range e.names {
		if !strings.ContainsAny(n, "*?[") {
			addrs, _ := resolveHost(n)
			for _, a := range addrs {
				e.addIP(a)
			}
		}
	}
}

// lookupHost resolves the names found during discovery. A name that is
// excluded or belongs to a third party gives no addresses, and the ones it has
// are left alone even when another source finds them.
func lookupHost(name string) ([]string, error) {
	addrs, err := resolveHost(name)
	if err != nil {
		return nil, err
	}
	if err := checkName(name, canonicalName(name), addrs); err != nil {
		return nil, err
	}
	return addrs, nil
}

// checkName decides whether the servers behind a name can be candidates. If not,
// it leaves their addresses out for good.
func checkName(name, target string, addrs []string) error {
	reason := ""
	if e := edgeOf(target); e != "" {
		reason = "entry point of " + e
	} else if exclusions.host(name) {
		reason = "excluded"
	} else if p := thirdParty(target); p != "" && !includeThirdParty {
		reason = "hosted by " + p
	}
	if reason == "" {
		noteName(name, target, addrs)
		return nil
	}
	for _, a := range addrs {
		exclusions.addIP(a)
	}
	return fmt.Errorf("%s: %s", name, reason)
}
