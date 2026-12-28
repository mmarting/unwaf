package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The certificate index is a set of public lists with the names in the
// certificate of every server of the big clouds. An origin that hides its IP
// from the DNS still shows a certificate for the site to anyone who connects.
//
// The lists are made by kaeferjaeger.gay and take about 400 MB, so they are
// only downloaded with --update-certs and searched on disk afterwards. Any other
// .txt.gz file in the same folder and format is searched too.
//
// They are data and nothing in them is run, but they are not trusted either: a
// server gets no web request unless it still shows a certificate for the site.
var (
	certIndexURL    = "https://kaeferjaeger.gay/sni-ip-ranges/%s/ipv4_merged_sni.txt"
	certIndexClouds = []string{"amazon", "digitalocean", "google", "microsoft", "oracle"}
	// The second source, for when the first one fails or stops being updated. It
	// has AWS and Google Cloud, on port 443.
	backupIndexURL = "https://codeload.github.com/trickest/cloud/tar.gz/refs/heads/main"
)

const (
	certIndexSource = "Cloud certificates"
	// certIndexOld is when the lists are worth downloading again: cloud
	// addresses change hands.
	certIndexOld = 30 * 24 * time.Hour
	// maxCertHits limits the servers taken from the index. Large companies have
	// hundreds with the same certificate.
	maxCertHits = 100
	// Limits for a download, several times over the largest list today.
	maxCertList = 2 << 30  // as it comes
	maxCertText = 16 << 30 // decompressed

	backupIndexFile = "second-source.txt.gz"
)

var certIndexLine = regexp.MustCompile(`^([0-9.]+):([0-9]+) -- \[(.*)\]$`)

// certHit is a server of the index with a certificate for the domain.
type certHit struct {
	IP    string
	Port  int
	Name  string // the name in the certificate that covers the domain
	Exact bool   // it is the domain itself, not a wildcard
}

func certIndexDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "unwaf", "certs"), nil
}

// updateCertIndex downloads the lists. The ones that fail keep their previous
// version, and a second source fills in for the largest clouds.
func updateCertIndex(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// No total time limit: some lists are large.
	client := &http.Client{Transport: serviceClient.Transport, CheckRedirect: serviceClient.CheckRedirect}
	var failed []string
	for _, cloud := range certIndexClouds {
		n, err := downloadCertList(ctx, client, fmt.Sprintf(certIndexURL, cloud), filepath.Join(dir, cloud+".txt.gz"))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			logWarn("%s: %v", cloud, err)
			failed = append(failed, cloud)
			continue
		}
		logFound("%-13s %d MB", cloud, n>>20)
	}
	// A list that nobody updates any more is as bad as one that is gone.
	stale := func(cloud string) bool {
		info, err := os.Stat(filepath.Join(dir, cloud+".txt.gz"))
		return err != nil || time.Since(info.ModTime()) > certIndexOld
	}
	backup := filepath.Join(dir, backupIndexFile)
	if !slices.ContainsFunc([]string{"amazon", "google"}, func(c string) bool { return slices.Contains(failed, c) || stale(c) }) {
		os.Remove(backup) // it would only repeat the others
		return nil
	}
	logInfo("Some lists failed or are old. Adding the second source, which has AWS and Google Cloud...")
	n, err := downloadBackupIndex(ctx, client, backupIndexURL, backup)
	if err != nil && len(failed) == 0 {
		logWarn("second source: %v", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("the second source failed too, so the lists you already had stay as they were: %w", err)
	}
	logFound("%-13s %d MB", "second source", n>>20)
	return nil
}

func getCertList(ctx context.Context, client *http.Client, src string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "unwaf/"+version)
	// Asked for by hand, to save the lists as they come.
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	return resp, nil
}

func downloadCertList(ctx context.Context, client *http.Client, src, dst string) (int64, error) {
	resp, err := getCertList(ctx, client, src)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return saveCertList(dst, func(w io.Writer) (time.Time, error) {
		// The date of the list is what tells how old the data is, not ours.
		date, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
		body := &cappedReader{r: resp.Body, left: maxCertList}
		if resp.Header.Get("Content-Encoding") == "gzip" {
			_, err := io.Copy(w, body)
			return date, err
		}
		zw, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if _, err := io.Copy(zw, body); err != nil {
			return date, err
		}
		return date, zw.Close()
	})
}

// downloadBackupIndex downloads the lists of trickest/cloud, a compressed
// folder of CSV files, and saves them in the format of the others.
func downloadBackupIndex(ctx context.Context, client *http.Client, src, dst string) (int64, error) {
	resp, err := getCertList(ctx, client, src)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return saveCertList(dst, func(w io.Writer) (date time.Time, err error) {
		zr, err := gzip.NewReader(&cappedReader{r: resp.Body, left: maxCertList})
		if err != nil {
			return date, err
		}
		zw, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		tr := tar.NewReader(&cappedReader{r: zr, left: maxCertText})
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return date, zw.Close()
			}
			if err != nil {
				return date, err
			}
			if ok, _ := path.Match("*/ssl/*.csv", h.Name); ok {
				date = h.ModTime
				if err := convertCertCSV(zw, tr); err != nil {
					return date, fmt.Errorf("%s: %w", h.Name, err)
				}
			}
		}
	})
}

// convertCertCSV writes the servers of a CSV file, one per line. The columns
// are address, common name, five that are not used here, and more names.
func convertCertCSV(w io.Writer, r io.Reader) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord, cr.LazyQuotes, cr.ReuseRecord = -1, true, true
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(rec) < 7 || net.ParseIP(rec[0]) == nil {
			continue
		}
		var names []string
		for _, n := range append(strings.Split(rec[6], "|"), rec[1]) {
			n = strings.ToLower(n)
			if strings.Contains(n, ".") && isHostname(strings.TrimPrefix(n, "*.")) && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			if _, err := fmt.Fprintf(w, "%s:443 -- [%s]\n", rec[0], strings.Join(names, " ")); err != nil {
				return err
			}
		}
	}
}

// saveCertList saves what write gives. The previous list is replaced only when
// the new one is complete and looks like a list: a domain that expires answers
// with a page, not with an error.
func saveCertList(dst string, write func(io.Writer) (time.Time, error)) (int64, error) {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".download-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	date, err := write(tmp)
	if err != nil {
		return 0, err
	}
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := checkCertList(tmp.Name()); err != nil {
		return 0, err
	}
	if old, err := os.Stat(dst); err == nil && info.Size() < old.Size()/2 {
		return 0, fmt.Errorf("the new list is less than half the size of the previous one. To accept it, delete %s", dst)
	}
	if !date.IsZero() {
		os.Chtimes(tmp.Name(), date, date)
	}
	return info.Size(), os.Rename(tmp.Name(), dst)
}

// checkCertList reads a whole list to see that it is not cut. It looks at the
// format of the first lines, and then at one in a hundred.
func checkCertList(file string) error {
	lines, checked, good := 0, 0, 0
	err := eachCertLine(file, func(line []byte) error {
		if lines < 1000 || lines%100 == 0 {
			checked++
			if certIndexLine.Match(line) {
				good++
			}
		}
		lines++
		return nil
	})
	if err != nil {
		return fmt.Errorf("the download is damaged: %w", err)
	}
	if good == 0 || good*10 < checked*9 {
		return errors.New("what the server sent is not a list of certificates")
	}
	return nil
}

// cappedReader fails when there is more to read than expected.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if c.left -= int64(n); c.left < 0 {
		return 0, errors.New("larger than expected")
	}
	return n, err
}

// certIndexFiles returns the lists on disk and the date of the oldest one.
func certIndexFiles(dir string) (files []string, oldest time.Time) {
	files, _ = filepath.Glob(filepath.Join(dir, "*.txt.gz"))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && (oldest.IsZero() || info.ModTime().Before(oldest)) {
			oldest = info.ModTime()
		}
	}
	return files, oldest
}

// searchCertIndex returns the servers with a certificate that covers domain,
// the ones that name it first.
func searchCertIndex(ctx context.Context, files []string, domain string) ([]certHit, error) {
	domain = strings.ToLower(domain)
	var hits []certHit
	var mu sync.Mutex
	// Both names that cover a domain contain its registered domain.
	err := scanCertIndex(ctx, files, extractMainDomain(domain), func(ip string, port int, names []string) {
		if name := coveringName(names, domain); name != "" {
			mu.Lock()
			defer mu.Unlock()
			hits = append(hits, certHit{IP: ip, Port: port, Name: name, Exact: name == domain})
		}
	})
	sortHits(hits)
	return hits, err
}

func sortHits(hits []certHit) {
	sort.SliceStable(hits, func(a, b int) bool {
		if hits[a].Exact != hits[b].Exact {
			return hits[a].Exact
		}
		return hits[a].IP < hits[b].IP
	})
}

// scanCertIndex calls visit for every server whose certificate mentions needle.
// The lists are read at the same time, so visit must be safe for that.
func scanCertIndex(ctx context.Context, files []string, needle string, visit func(ip string, port int, names []string)) error {
	var firstErr error
	var mu sync.Mutex
	parallel(ctx, len(files), len(files), func(i int) {
		if err := scanCertList(ctx, files[i], []byte(needle), visit); err != nil {
			mu.Lock()
			defer mu.Unlock()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", filepath.Base(files[i]), err)
			}
		}
	})
	return firstErr
}

func scanCertList(ctx context.Context, file string, needle []byte, visit func(ip string, port int, names []string)) error {
	n := 0
	return eachCertLine(file, func(line []byte) error {
		if n++; n%100000 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		lowerASCII(line)
		if !bytes.Contains(line, needle) {
			return nil
		}
		m := certIndexLine.FindSubmatch(line)
		if m == nil {
			return nil
		}
		// The lists come from others. An address inside a network has no place in
		// them, and unwaf would connect to it from here.
		ip := string(m[1])
		port, err := strconv.ParseUint(string(m[2]), 10, 16)
		if err != nil || port == 0 || net.ParseIP(ip) == nil || isPrivateIP(ip) {
			return nil
		}
		visit(ip, int(port), strings.Fields(string(m[3])))
		return nil
	})
}

// eachCertLine calls f for every line of a list, until it returns an error.
func eachCertLine(file string, f func(line []byte) error) error {
	fd, err := os.Open(file)
	if err != nil {
		return err
	}
	defer fd.Close()
	zr, err := gzip.NewReader(fd)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(&cappedReader{r: zr, left: maxCertText})
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if err := f(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

// lowerASCII changes b in place: with almost 2 GB of names, a copy of each line
// is too slow.
func lowerASCII(b []byte) {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
}

// coveringName returns the name of a certificate that is valid for domain,
// better the domain itself than a wildcard.
func coveringName(names []string, domain string) string {
	_, parent, _ := strings.Cut(domain, ".")
	wildcard := ""
	for _, n := range names {
		switch n {
		case domain:
			return n
		case "*." + parent:
			wildcard = n
		}
	}
	return wildcard
}

// certCandidates turns the servers found in the index into candidates. It
// returns the port where each one showed the certificate.
func certCandidates(hits []certHit, domain string) (ips []string, ports map[string]int) {
	ports = map[string]int{}
	left := 0
	for _, h := range hits {
		if _, seen := ports[h.IP]; seen || isWAFIP(h.IP) || exclusions.ip(h.IP) {
			continue
		}
		if len(ips) == maxCertHits {
			left++
			continue
		}
		ips = append(ips, h.IP)
		ports[h.IP] = h.Port
		noteName(h.Name, "", []string{h.IP})
	}
	if left > 0 {
		logWarn("%d more servers have a certificate for %s. Taking the first %d.", left, domain, maxCertHits)
	}
	return ips, ports
}

// dropReassigned asks the servers of the index for their certificate again. A
// cloud address may belong to someone else by now, and then it gets nothing
// more from us. The ones that do not answer stay: they may let only the WAF in.
func dropReassigned(ctx context.Context, cands []Candidate, domain string, opts *processOptions) []Candidate {
	drop := make([]bool, len(cands))
	parallel(ctx, len(cands), opts.workers, func(i int) {
		if c := cands[i]; c.CertPort != 0 {
			cert, err := fetchCert(ctx, c.IP, domain, c.CertPort, opts.timeout)
			drop[i] = err == nil && !checkCert(cert, domain).Match
		}
	})
	var kept []Candidate
	for i, c := range cands {
		if !drop[i] {
			kept = append(kept, c)
		}
	}
	return kept
}
