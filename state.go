package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// earlierRun is the source of the servers that come from the state file.
const earlierRun = "Earlier run"

// exitNew is the exit code when --state finds something that was not there in
// the last run, so that a scheduled task can raise an alert.
const exitNew = 3

// state is what --state keeps between runs: the servers found for each site.
type state struct {
	Version int                                `json:"version"`
	Updated string                             `json:"updated"`
	Sites   map[string]map[string]*knownServer `json:"sites"` // name, then IP

	file     string
	firstRun bool
	added    int
	gone     int
	kept     int
	unsure   int // known, but this run could not check them
}

type knownServer struct {
	Port       int    `json:"port"`
	Confidence string `json:"confidence"`
	CertValid  bool   `json:"cert_valid_for_domain"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
}

func loadState(file string) (*state, error) {
	s := &state{Version: 1, Sites: map[string]map[string]*knownServer{}, file: file}
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		s.firstRun = true
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s is not a state file of unwaf: %w", file, err)
	}
	if s.Version != 1 || s.Sites == nil {
		return nil, fmt.Errorf("%s is not a state file that this version can read", file)
	}
	return s, nil
}

// save replaces the file in one step, so an interrupted run cannot break it.
// Only the owner can read it: it lists ways around the WAF.
func (s *state) save() error {
	s.Updated = time.Now().UTC().Format(time.RFC3339)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.file), ".unwaf-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.file)
}

// namesUnder returns the known sites of a domain, itself included.
func (s *state) namesUnder(domain string) []string {
	if s == nil {
		return nil
	}
	var names []string
	for _, n := range mapKeys(s.Sites) {
		if n == domain || strings.HasSuffix(n, "."+domain) {
			names = append(names, n)
		}
	}
	return names
}

// candidates returns the known servers of a site, to look at them again even if
// no source mentions them today.
func (s *state) candidates(site string) []Candidate {
	if s == nil {
		return nil
	}
	var cands []Candidate
	for _, ip := range mapKeys(s.Sites[site]) {
		c := Candidate{IP: ip, Source: earlierRun}
		// It showed the certificate of the site, so it has to show it again
		// before getting a request: the address may have changed hands.
		if k := s.Sites[site][ip]; k.CertValid && isTLSPort(k.Port) {
			c.CertPort = k.Port
		}
		cands = append(cands, c)
	}
	return cands
}

// compare marks what is new in results, records it, and returns the known
// servers that were checked and no longer answer as the site. complete is false
// when the run could not look well enough to say that something is gone.
func (s *state) compare(site string, results []BypassResult, checked map[string]bool, complete bool) (gone []string) {
	now := time.Now().UTC().Format(time.RFC3339)
	known := s.Sites[site]
	if known == nil {
		known = map[string]*knownServer{}
	}
	seen := map[string]bool{}
	for i := range results {
		r := &results[i]
		if seen[r.IP] {
			continue // another port of the same server
		}
		seen[r.IP] = true
		k := known[r.IP]
		if k == nil {
			k = &knownServer{FirstSeen: now}
			known[r.IP] = k
			r.New = true
		} else if r.Confidence == confProven && k.Confidence != confProven {
			r.New = true
		}
		if r.New {
			s.added++
		} else {
			s.kept++
		}
		k.Port, k.CertValid, k.LastSeen = r.Port, r.CertValid, now
		// A run without --prove does not take back a proof.
		if k.Confidence != confProven {
			k.Confidence = r.Confidence
		}
	}
	if complete {
		for _, ip := range mapKeys(known) {
			if !seen[ip] && checked[ip] {
				gone = append(gone, ip)
				delete(known, ip)
			}
		}
	}
	s.gone += len(gone)
	for ip := range known {
		if !seen[ip] {
			s.unsure++
		}
	}
	delete(s.Sites, site)
	if len(known) > 0 {
		s.Sites[site] = known
	}
	return gone
}

func (s *state) printSummary() {
	sectionHeader("Changes")
	if s.firstRun {
		logInfo("First run with %s: %s recorded.", s.file, count(s.added, "server"))
		return
	}
	logInfo("Since %s:", s.Updated)
	if s.added > 0 {
		logFound("%d new", s.added)
	}
	logInfo("%d no longer there, %d as before", s.gone, s.kept)
	if s.unsure > 0 {
		logWarn("%d known servers could not be checked this time", s.unsure)
	}
}
