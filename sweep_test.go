package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// vhosts answers each name with its page, and any other name with fallback.
func vhosts(pages map[string]string, fallback http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if body, ok := pages[r.Host]; ok {
			io.WriteString(w, body)
			return
		}
		fallback(w, r)
	}
}

func notFound(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(404)
	io.WriteString(w, "not found")
}

func TestMatchShared(t *testing.T) {
	n := fakeNet{}
	_, opts := setup(t, n)
	wild := newCert(t, "CA", "*.example.com")
	api := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Cf-Ray", "abc")
		notFound(w, r)
	}
	defer n.add("shop.example.com:443", edgeHandler, wild)()
	defer n.add("api.example.com:443", api, wild)()
	defer n.add("blocked.example.com:443", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }, wild)()

	var toReassigned atomic.Int32
	defer n.add("203.0.113.1:443", vhosts(map[string]string{"shop.example.com": site}, serve(other)), wild)()
	defer n.add("203.0.113.2:443", notFound, wild)() // 404 for any name: says nothing about api
	defer n.add("203.0.113.3:443", func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "api.example.com" {
			notFound(w, r)
			return
		}
		io.WriteString(w, other)
	}, wild)()
	defer n.add("203.0.113.4:443", func(w http.ResponseWriter, r *http.Request) {
		toReassigned.Add(1)
		io.WriteString(w, site)
	}, newCert(t, "CA", "*.someone-else.test"))()

	parents := []string{"example.com"}
	servers := []sharedServer{
		{"203.0.113.1", 443, parents}, {"203.0.113.2", 443, parents}, {"203.0.113.3", 443, parents},
		{"203.0.113.4", 443, parents}, {"203.0.113.5", 443, parents}, // the last one is closed
	}
	names := []string{"api.example.com", "blocked.example.com", "shop.example.com", "a.b.example.com"}
	got := matchShared(context.Background(), names, servers, 100, nil, opts)
	if len(got) != 2 || hitsText(got["shop.example.com"]) != "203.0.113.1" || hitsText(got["api.example.com"]) != "203.0.113.3" {
		t.Errorf("got %+v", got)
	}
	if toReassigned.Load() != 0 {
		t.Error("sent a web request to a server that belongs to someone else")
	}
	if got := matchShared(context.Background(), names, servers, 0, nil, opts); len(got) != 0 {
		t.Errorf("went over the limit: %+v", got)
	}
	known := map[string][]certHit{"shop.example.com": {{IP: "203.0.113.1"}}}
	if got := matchShared(context.Background(), names, servers, 100, known, opts); len(got["shop.example.com"]) != 0 {
		t.Errorf("asked again for a known server: %+v", got)
	}
}

// An error page and a certificate are not enough when the server answers that to
// any name.
func TestErrorForAnyName(t *testing.T) {
	n := fakeNet{}
	_, opts := setup(t, n)
	login := func(realm string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(realmHeader, realm)
			w.WriteHeader(401)
		}
	}
	const name, prompt401 = "api.example.com", `Basic realm="Staff"`
	wild, exact := newCert(t, "CA", "*.example.com"), newCert(t, "CA", name)
	defer n.add("203.0.113.1:443", notFound, wild)()
	defer n.add("203.0.113.2:443", notFound, exact)()
	defer n.add("203.0.113.3:443", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != name {
			http.Redirect(w, r, "https://elsewhere.test/", 302)
			return
		}
		notFound(w, r)
	}, wild)()
	defer n.add("203.0.113.4:443", login(prompt401), exact)()
	defer n.add("203.0.113.5:443", login(`Basic realm="Other"`), exact)()
	defer n.add("203.0.113.6:443", login(prompt401), wild)()
	defer n.add("203.0.113.7:443", serve(site), exact)()

	missing := &page{Status: 404, Header: http.Header{}}
	prompt := &page{Status: 401, Header: http.Header{realmHeader: {prompt401}}}
	for _, c := range []struct {
		ip       string
		ref      *page
		want     bool
		provable bool
	}{
		{"203.0.113.1", missing, false, false},
		{"203.0.113.2", missing, true, false}, // it may be, but nothing shows it
		{"203.0.113.3", missing, true, true},
		{"203.0.113.4", prompt, true, true},
		{"203.0.113.5", prompt, true, false},
		{"203.0.113.6", prompt, false, false},
		{"203.0.113.2", nil, false, false}, // the WAF hides the page and the server knows no such name
		{"203.0.113.7", nil, true, true},
	} {
		r := verifyCandidate(context.Background(), &reference{Domain: name, Page: c.ref}, c.ip, 443, "test", 60, opts.timeout)
		if (r != nil) != c.want || (r != nil && r.sharedError == c.provable) {
			t.Errorf("%s: got %+v, want a result: %v, provable: %v", c.ip, r, c.want, c.provable)
		}
	}
}

func TestSweepShared(t *testing.T) {
	dir := t.TempDir()
	certList(t, dir, "amazon",
		"203.0.113.1:443 -- [*.example.com example.com]",
		"203.0.113.2:443 -- [*.example.com example.com]",
		"203.0.113.3:443 -- [*.dev.example.com]",
		"203.0.113.4:443 -- [*.notexample.com *.com]",
		"104.16.0.1:443 -- [*.example.com]")
	files, _ := certIndexFiles(dir)
	lookup := func(string) ([]string, string, error) { return []string{"104.18.0.1"}, "", nil }
	res, err := sweepDomain(context.Background(), files, "example.com", []string{"app.example.com", "example.com"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Behind, " "); got != "app.example.com example.com" || res.Seen != 2 {
		t.Errorf("behind a WAF: %s, seen %d", got, res.Seen)
	}
	var order []string
	for _, s := range res.Shared {
		order = append(order, s.IP)
	}
	// The one with a different certificate goes before the second copy.
	if got := strings.Join(order, " "); got != "203.0.113.1 203.0.113.3 203.0.113.2" {
		t.Errorf("wildcard servers: %s", got)
	}
	res, _ = sweepDomain(context.Background(), files, "app.example.com", nil, lookup)
	if len(res.Shared) != 2 || !res.Shared[0].covers("app.example.com") || res.Shared[0].covers("a.app.example.com") {
		t.Errorf("sweep of a subdomain: %+v", res.Shared)
	}
}

func TestCleanNames(t *testing.T) {
	got := cleanNames([]string{"*.A.example.com", "a.example.com.", "bad name.example.com", "x@example.com", "notexample.com", "example.com", "", "-H.example.com/x"}, "example.com")
	if strings.Join(got, " ") != "a.example.com example.com" {
		t.Errorf("got %q", got)
	}
}

func TestState(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	run := func(complete bool, checked string, results ...BypassResult) (*state, []BypassResult, []string) {
		t.Helper()
		s, err := loadState(file)
		if err != nil {
			t.Fatal(err)
		}
		c := map[string]bool{}
		for _, ip := range strings.Fields(checked) {
			c[ip] = true
		}
		gone := s.compare("example.com", results, c, complete)
		if err := s.save(); err != nil {
			t.Fatal(err)
		}
		return s, results, gone
	}
	a := BypassResult{IP: "203.0.113.1", Port: 443, Confidence: confHigh, CertValid: true}
	b := BypassResult{IP: "203.0.113.2", Port: 80, Confidence: confMedium}

	s, res, _ := run(true, "203.0.113.1 203.0.113.2", a, b)
	if !s.firstRun || s.added != 2 || !res[0].New {
		t.Errorf("first run: %+v", s)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the state: %v", info.Mode())
	}
	s, res, gone := run(true, "203.0.113.1 203.0.113.2", a, b)
	if s.firstRun || s.added != 0 || s.kept != 2 || res[0].New || len(gone) != 0 {
		t.Errorf("nothing changed: %+v, gone %v", s, gone)
	}
	cands := s.candidates("example.com")
	if len(cands) != 2 || cands[0].CertPort != 443 || cands[1].CertPort != 0 {
		t.Errorf("candidates: %+v", cands)
	}
	// Neither an incomplete run nor a server that was not checked is a change.
	if s, _, gone = run(false, "203.0.113.1 203.0.113.2"); len(gone) != 0 || s.unsure != 2 {
		t.Errorf("incomplete run: gone %v, %d not checked", gone, s.unsure)
	}
	if _, _, gone = run(true, "203.0.113.1", a); len(gone) != 0 {
		t.Errorf("not checked: gone %v", gone)
	}
	a.Confidence = confProven
	if s, res, gone = run(true, "203.0.113.1 203.0.113.2", a); s.added != 1 || !res[0].New || strings.Join(gone, " ") != "203.0.113.2" {
		t.Errorf("now proven: %+v, gone %v", s, gone)
	}
	// Without --prove it comes back as high, and that is no news.
	a.Confidence = confHigh
	run(true, "203.0.113.1", a)
	a.Confidence = confProven
	if s, _, _ = run(true, "203.0.113.1", a); s.added != 0 {
		t.Errorf("proven again: %+v", s)
	}
	if s, _, gone = run(true, "203.0.113.1"); len(gone) != 1 || len(s.Sites) != 0 {
		t.Errorf("fixed: %+v, gone %v", s.Sites, gone)
	}
	os.WriteFile(file, []byte("192.0.2.1\n"), 0o600)
	if _, err := loadState(file); err == nil {
		t.Error("accepted a file that is not a state")
	}
}

func TestReport(t *testing.T) {
	for _, in := range []carrier{inQuery, inHeader} {
		dir := t.TempDir()
		pr := blockedProbe{probes[1], in, 403, 200} // the one with a quote
		out := &JSONOutput{Domain: "example.com", WAFName: "Cloudflare", base: "https://example.com", Bypasses: []BypassResult{
			{IP: "203.0.113.1", Port: 443, Confidence: confProven, StatusCode: 200, Similarity: 99.6, CertValid: true, Source: certIndexSource,
				Proof: &Proof{Probe: "sqli", WAFStatus: 403, OriginStatus: 200, blocked: pr}},
			{IP: "203.0.113.9", Port: 443, Confidence: confHigh},
		}}
		file := filepath.Join(dir, "report.md")
		if n, err := writeReport(file, []*JSONOutput{nil, out, {Domain: "other.test"}}); n != 1 || err != nil {
			t.Fatalf("%d sites, %v", n, err)
		}
		b, _ := os.ReadFile(file)
		text := string(b)
		for _, want := range []string{"example.com", "HTTP 403", "Authenticated Origin Pulls", "--resolve 'example.com:443:203.0.113.1'"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is missing", in, want)
			}
		}
		if strings.Contains(text, "203.0.113.9") || strings.Contains(text, "%!") {
			t.Errorf("%s: unproven server or broken format:\n%s", in, text)
		}
		// The commands have to survive the shell with the test text intact.
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(line, "curl ") {
				continue
			}
			got, err := exec.Command("sh", "-c", `curl() { printf '%s\n' "$@"; }; `+line).Output()
			if err != nil {
				t.Fatal(err)
			}
			if in == inHeader && !strings.Contains(line, "hello") && !strings.Contains(string(got), "\n"+probeHeader+": "+probes[1].Value+"\n") {
				t.Errorf("the shell changes the command: %s", got)
			}
		}
	}
	file := filepath.Join(t.TempDir(), "none.md")
	if n, err := writeReport(file, []*JSONOutput{{Domain: "example.com"}}); n != 0 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("wrote a report with nothing proven")
	}
}
