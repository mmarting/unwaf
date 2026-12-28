package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/time/rate"
)

const version = "4.0.1"

func main() {
	domain := flag.String("domain", "", "The domain to check")
	flag.StringVar(domain, "d", "", "The domain to check (shorthand)")
	source := flag.String("source", "", "The source HTML file to compare")
	flag.StringVar(source, "s", "", "The source HTML file to compare (shorthand)")
	configPath := flag.String("config", filepath.Join(os.Getenv("HOME"), ".unwaf.conf"), "The config file path")
	flag.StringVar(configPath, "c", filepath.Join(os.Getenv("HOME"), ".unwaf.conf"), "The config file path (shorthand)")
	threshold := flag.Float64("threshold", 60, "Similarity threshold percentage")
	flag.Float64Var(threshold, "t", 60, "Similarity threshold percentage (shorthand)")
	numWorkers := flag.Int("workers", 50, "Number of concurrent workers")
	flag.IntVar(numWorkers, "w", 50, "Number of concurrent workers (shorthand)")
	verbose := flag.Bool("verbose", false, "Enable verbose output")
	flag.BoolVar(verbose, "v", false, "Enable verbose output (shorthand)")
	quiet := flag.Bool("quiet", false, "Silent mode: only output bypass IPs, one per line")
	flag.BoolVar(quiet, "q", false, "Silent mode (shorthand)")
	help := flag.Bool("help", false, "Display help information")
	flag.BoolVar(help, "h", false, "Display help information (shorthand)")

	// New flags
	showVersion := flag.Bool("version", false, "Print version and exit")
	timeoutSec := flag.Int("timeout", 10, "HTTP timeout in seconds")
	rateLimit := flag.Int("rate-limit", 0, "Max requests and connections per second (0=unlimited)")
	proxyURL := flag.String("proxy", "", "Proxy URL (http:// or socks5://)")
	scanNeighbors := flag.Bool("scan-neighbors", false, "Scan /24 neighbors of confirmed bypass IPs")
	jsonOutput := flag.Bool("json", false, "Output results as JSON")
	listFile := flag.String("list", "", "File containing domains to check, one per line")
	flag.StringVar(listFile, "l", "", "File containing domains (shorthand)")
	outputFile := flag.String("output", "", "Write results to file")
	flag.StringVar(outputFile, "o", "", "Write results to file (shorthand)")
	subdomainFile := flag.String("subdomains", "", "File containing custom subdomains to probe")
	flag.StringVar(subdomainFile, "sb", "", "File containing custom subdomains (shorthand)")
	ipListFile := flag.String("ip-list", "", "File containing custom IPs to check, one per line")
	flag.StringVar(ipListFile, "I", "", "File containing custom IPs (shorthand)")
	prove := flag.Bool("prove", false, "Prove each bypass: same test request through the WAF and straight to the origin")
	flag.Var(&extraHeaders, "H", "Extra header for the site and the candidates, repeatable (\"X-Bug-Bounty: user\")")
	flag.Var(&extraHeaders, "header", "Extra header, repeatable")
	flag.Var(exclusions, "exclude", "Names, IPs or ranges to leave alone, comma-separated (dev*.example.com,192.0.2.0/24)")
	flag.BoolVar(&includeThirdParty, "include-third-party", false, "Also check servers of known third-party services")
	updateCerts := flag.Bool("update-certs", false, "Download the lists of certificates seen in the big clouds (about 400 MB)")
	sweep := flag.Bool("sweep", false, "Find and check every name of the domain that is behind a WAF and shows its certificate elsewhere")
	listOnly := flag.Bool("list-only", false, "List the candidates and stop, without connecting to them")

	reportFile := flag.String("report", "", "Write the proven bypasses to a Markdown file (implies --prove)")
	stateFile := flag.String("state", "", "Remember what is found in this file and point out what is new since the last run")
	sweepLimit := flag.Int("sweep-limit", defaultSweepLimit, "With --sweep, how many combinations of name and wildcard server to try (0=none)")

	flag.Parse()

	if *showVersion {
		fmt.Printf("unwaf v%s\n", version)
		os.Exit(0)
	}

	if *help {
		showUsage()
		os.Exit(0)
	}
	if *domain == "" && *listFile == "" && !*updateCerts {
		showUsage()
		os.Exit(1)
	}

	// Set up context with signal handling
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Initialize HTTP client
	timeout := time.Duration(*timeoutSec) * time.Second
	var err error
	if tcpDial, err = newDialer(timeout, *proxyURL); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	appHTTPClient = newHTTPClient(timeout, tcpDial)
	serviceClient = newServiceClient(timeout, tcpDial)

	// Initialize rate limiter
	if *rateLimit > 0 {
		rateLimiter = rate.NewLimiter(rate.Limit(*rateLimit), *rateLimit)
	}

	// Silent mode for JSON or quiet
	silent = *quiet || *jsonOutput

	certDir, err := certIndexDir()
	if err != nil {
		logWarn("No cache folder, so the certificate lists cannot be used: %v", err)
	}
	if *updateCerts {
		if err == nil {
			logInfo("Downloading the certificate lists to %s...", certDir)
			err = updateCertIndex(ctx, certDir)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error updating the certificate lists: %v\n", err)
			os.Exit(1)
		}
		if *domain == "" && *listFile == "" {
			return
		}
	}

	// Collect domains
	var domains []string
	if *listFile != "" {
		f, err := os.Open(*listFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening list file: %v\n", err)
			os.Exit(1)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			d := sanitizeDomain(line)
			if d != "" {
				domains = append(domains, d)
			}
		}
		f.Close()
		if len(domains) == 0 {
			fmt.Fprintln(os.Stderr, "Error: no valid domains in list file.")
			os.Exit(1)
		}
	}
	if *domain != "" {
		d := sanitizeDomain(*domain)
		if d == "" {
			fmt.Fprintln(os.Stderr, "Error: invalid domain after sanitization.")
			os.Exit(1)
		}
		domains = append(domains, d)
	}

	if len(domains) == 0 {
		showUsage()
		os.Exit(1)
	}

	// Collect custom IPs
	var customIPs []string
	if *ipListFile != "" {
		f, err := os.Open(*ipListFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening IP list file: %v\n", err)
			os.Exit(1)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// Basic IP validation
			if ip := net.ParseIP(line); ip != nil {
				customIPs = append(customIPs, line)
			}
		}
		f.Close()
	}

	portTimeout := timeout / 5
	if portTimeout < 2*time.Second {
		portTimeout = 2 * time.Second
	}

	opts := &processOptions{
		source:        *source,
		configPath:    *configPath,
		threshold:     *threshold,
		workers:       *numWorkers,
		verbose:       *verbose,
		scanNeighbors: *scanNeighbors,
		jsonMode:      *jsonOutput,
		outputFile:    *outputFile,
		portTimeout:   portTimeout,
		subdomainFile: *subdomainFile,
		customIPs:     customIPs,
		timeout:       timeout,
		prove:         *prove || *reportFile != "",
		sweepLimit:    *sweepLimit,
		listOnly:      *listOnly,
		certDir:       certDir,
	}

	if *listOnly && (*reportFile != "" || *stateFile != "") {
		fmt.Fprintln(os.Stderr, "Error: --list-only checks nothing, so it cannot be used with --report or --state.")
		os.Exit(1)
	}
	if *stateFile != "" {
		if opts.state, err = loadState(*stateFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	if !silent && *sweep {
		target := strings.Join(domains, ", ")
		if len(domains) > 3 {
			target = count(len(domains), "domain")
		}
		showBanner(target)
	}
	if *sweep {
		if *source != "" {
			fmt.Fprintln(os.Stderr, "Error: --sweep checks several sites, so it cannot use the page given with -s.")
			os.Exit(1)
		}
		if domains, opts.hosts, err = sweepAll(ctx, domains, opts); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}
	check := processDomain
	if *sweep && *listOnly {
		if !*jsonOutput && !*quiet && *outputFile == "" {
			return // the sweep has printed the list already
		}
		check = listSwept
	}
	results := map[string]*JSONOutput{}
	var outputs []*JSONOutput
	failed := false
	for _, d := range domains {
		if ctx.Err() != nil {
			failed = true
			break
		}
		if !silent && !*sweep {
			showBanner(d)
		}
		if *sweep && !silent {
			fmt.Println()
			boldCyan.Printf("  ═══ %s ═══\n", d)
		}
		result := check(ctx, d, opts)
		if result == nil {
			failed = true
			continue
		}
		results[d] = result
		if *outputFile != "" && !*jsonOutput {
			if err := writeTextOutput(result, *outputFile, len(outputs) > 0); err != nil {
				fmt.Fprintf(os.Stderr, "Error writing %s: %v\n", *outputFile, err)
			}
		}
		outputs = append(outputs, result)
	}

	if *jsonOutput {
		var err error
		if len(domains) > 1 || *sweep {
			err = writeJSONOutput(append([]*JSONOutput{}, outputs...), *outputFile)
		} else if len(outputs) == 1 {
			err = writeJSONOutput(outputs[0], *outputFile)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error writing the results: %v\n", err)
			failed = true
		}
	} else if *sweep && !silent {
		printSweepSummary(domains, results)
	}

	if *reportFile != "" {
		n, err := writeReport(*reportFile, outputs)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "Error writing the report: %v\n", err)
			failed = true
		case n == 0:
			logInfo("No report: nothing was proven.")
		default:
			logFound("Report of %s in %s. Review it before sending it.", count(n, "site"), *reportFile)
		}
	}

	if opts.state != nil {
		opts.state.printSummary()
		if err := opts.state.save(); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving %s: %v\n", *stateFile, err)
			failed = true
		}
		// A scheduled task has to tell "nothing new" from "could not look".
		switch {
		case opts.state.added > 0:
			os.Exit(exitNew)
		case failed:
			os.Exit(1)
		}
	}
}

type processOptions struct {
	source        string
	configPath    string
	threshold     float64
	workers       int
	verbose       bool
	scanNeighbors bool
	jsonMode      bool
	outputFile    string
	portTimeout   time.Duration
	subdomainFile string
	customIPs     []string
	timeout       time.Duration
	prove         bool
	listOnly      bool
	certDir       string
	// hosts is set by a sweep: the names to check and their servers.
	hosts      map[string][]certHit
	sweepLimit int
	state      *state // nil without --state
}

type discoveryStep struct {
	name    string
	label   string
	enabled bool
	run     func() ([]string, error)
}

func processDomain(ctx context.Context, domain string, opts *processOptions) *JSONOutput {
	config, err := loadConfig(opts.configPath)
	if err != nil {
		config = &Config{}
	}

	mainDomain := extractMainDomain(domain)

	jsonOut := &JSONOutput{
		Version:   version,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Domain:    domain,
		Sources:   make(map[string]int),
	}

	updateEdgeRanges(ctx, serviceClient, opts.verbose)

	// ── WAF Detection ──
	sectionHeader("WAF Detection")

	currentIPs, dnsErr := resolveHost(domain)
	if dnsErr != nil {
		logError("Could not resolve domain %s: %v", domain, dnsErr)
		return nil
	}

	jsonOut.CurrentIPs = currentIPs

	currentIPSet := make(map[string]bool)
	for _, ip := range currentIPs {
		currentIPSet[ip] = true
	}

	behindWAF := false
	for _, ip := range currentIPs {
		if isWAFIP(ip) {
			behindWAF = true
			break
		}
	}

	wafName := detectWAF(ctx, domain, appHTTPClient)

	if wafName != "" {
		logFound("Detected WAF: %s", wafName)
		behindWAF = true
	} else if behindWAF {
		logFound("Domain resolves to known WAF/CDN IP range.")
	}

	jsonOut.WAFDetected = behindWAF
	jsonOut.WAFName = wafName

	logInfo("Current DNS A records: %s", strings.Join(currentIPs, ", "))

	if !behindWAF {
		logWarn("Domain does NOT appear to be behind a WAF/CDN.")
		logWarn("Current IPs (%s) are not in known WAF/CDN ranges.", strings.Join(currentIPs, ", "))
		logWarn("The domain may be directly accessible: no bypass needed.")
		logInfo("Continuing anyway in case of an unrecognized WAF...")
	}

	// ── Favicon Hashes ──
	sectionHeader("Favicon Fingerprint")
	faviconHashes := getFaviconHashes(ctx, domain)
	var mmh3Hash int32
	if faviconHashes != nil {
		logFound("Favicon MD5:    %s", faviconHashes.MD5)
		logFound("Favicon SHA256: %s", faviconHashes.SHA256)
		logFound("Favicon MMH3:   %d", faviconHashes.MMH3)
		logInfo("Shodan query: http.favicon.hash:%d", faviconHashes.MMH3)
		mmh3Hash = faviconHashes.MMH3
		jsonOut.FaviconMD5 = faviconHashes.MD5
		jsonOut.FaviconSHA256 = faviconHashes.SHA256
		jsonOut.FaviconMMH3 = faviconHashes.MMH3
	} else {
		logWarn("No favicon found or could not be fetched.")
	}

	// ── Fetch original HTML + headers ──
	sectionHeader("Reference HTML")
	ref := &reference{Domain: domain, WAF: wafName}
	base := "https://" + domain
	if opts.source != "" {
		f, err := os.Open(opts.source)
		if err != nil {
			logError("Error reading source HTML file: %v", err)
			return nil
		}
		ref.Page = parsePage(f, http.StatusOK, http.Header{})
		f.Close()
		logFound("Loaded reference HTML from file: %s", opts.source)
	} else {
		p, err := fetchPage(ctx, appHTTPClient, base, 1)
		if err != nil {
			base = "http://" + domain
			p, err = fetchPage(ctx, appHTTPClient, base, 1)
		}
		switch {
		case err != nil:
			logWarn("Could not fetch the page: %v", err)
		case !p.isAnswer():
			logWarn("The site answered HTTP %d: this is not the page we want to compare with.", p.Status)
		default:
			ref.Page = p
			logFound("Fetched reference page from %s (status %d, %d words, %d resources)", domain, p.Status, p.words, len(p.Assets))
			if p.isBare() {
				logInfo("Many servers answer like this, so only the ones with a certificate for the site will count.")
			}
		}
		if ref.Page == nil {
			if p, err := archivedPage(ctx, domain); err != nil {
				logWarn("No archived copy either: %v", err)
			} else {
				ref.Page = p
				logFound("Comparing with the last copy in the Wayback Machine (%d words, %d resources)", p.words, len(p.Assets))
			}
		}
		if ref.Page == nil {
			logWarn("Only certificates can point to the origin now, so results will have low confidence.")
			logInfo("Save the page from your browser and pass it with --source / -s.")
		}
	}

	// ── IP Discovery ──
	exclusions.resolve()
	sectionHeader("IP Discovery")
	var allIPs []string
	ipSources := make(map[string]string)

	addIPs := func(source string, ips []string) {
		for _, ip := range ips {
			if !isWAFIP(ip) && !isPrivateIP(ip) {
				if _, exists := ipSources[ip]; !exists {
					ipSources[ip] = source
				}
			}
		}
		allIPs = append(allIPs, ips...)
		jsonOut.Sources[source] = len(ips)
	}

	// Add custom IPs first if provided
	if len(opts.customIPs) > 0 {
		addIPs("Custom IP List", opts.customIPs)
	}

	certFiles, certDate := certIndexFiles(opts.certDir)
	knownHits, fromSweep := opts.hosts[domain]
	var certPorts map[string]int

	// Build dynamic discovery steps
	steps := []discoveryStep{
		{name: "SPF", label: "SPF Records", enabled: true, run: func() ([]string, error) {
			return extractIPsFromSPF(mainDomain)
		}},
		{name: "MX", label: "MX Records", enabled: true, run: func() ([]string, error) {
			return extractIPsFromMX(mainDomain)
		}},
		{name: "Subdomain", label: "Common Origin Subdomains", enabled: true, run: func() ([]string, error) {
			return extractIPsFromSubdomains(ctx, mainDomain, opts.subdomainFile, opts.verbose), nil
		}},
		{name: "CT/crt.sh", label: "Certificate Transparency (crt.sh)", enabled: true, run: func() ([]string, error) {
			return extractIPsFromCrtSh(ctx, mainDomain, opts.verbose)
		}},
		{name: "OTX", label: "AlienVault OTX Passive DNS", enabled: true, run: func() ([]string, error) {
			return fetchIPsFromOTX(ctx, mainDomain, config.OTXAPIKey)
		}},
		{name: "RapidDNS", label: "RapidDNS Subdomains", enabled: true, run: func() ([]string, error) {
			return fetchIPsFromRapidDNS(ctx, mainDomain, opts.verbose)
		}},
		{name: "HackerTarget", label: "HackerTarget Host Search", enabled: true, run: func() ([]string, error) {
			return fetchIPsFromHackerTarget(ctx, mainDomain)
		}},
		{name: "Wayback", label: "Wayback Machine Archives", enabled: true, run: func() ([]string, error) {
			return fetchIPsFromWayback(ctx, mainDomain, opts.verbose)
		}},
		{name: certIndexSource, label: "Certificates Seen in the Big Clouds", enabled: len(certFiles) > 0, run: func() (ips []string, err error) {
			hits := knownHits
			if !fromSweep {
				warnOldIndex(certDate)
				hits, err = searchCertIndex(ctx, certFiles, domain)
			}
			ips, certPorts = certCandidates(hits, domain)
			return ips, err
		}},
		{name: "ViewDNS", label: "ViewDNS IP History", enabled: config.ViewDNS != "", run: func() ([]string, error) {
			return fetchIPsFromViewDNS(ctx, mainDomain, config.ViewDNS)
		}},
		{name: "SecurityTrails", label: "SecurityTrails DNS History", enabled: config.SecurityTrails != "", run: func() ([]string, error) {
			return fetchIPsFromSecurityTrails(ctx, mainDomain, config.SecurityTrails)
		}},
		{name: "Censys", label: "Censys SSL Certificate Search", enabled: config.CensysToken != "", run: func() ([]string, error) {
			return fetchIPsFromCensys(ctx, mainDomain, config.CensysToken, config.CensysOrgID)
		}},
		{name: "Shodan", label: "Shodan Host Search", enabled: config.ShodanAPIKey != "", run: func() ([]string, error) {
			return fetchIPsFromShodan(ctx, mainDomain, config.ShodanAPIKey, mmh3Hash)
		}},
		{name: "DNSDB", label: "DNSDB Historical DNS", enabled: config.DNSDBAPIKey != "", run: func() ([]string, error) {
			return fetchIPsFromDNSDB(ctx, mainDomain, config.DNSDBAPIKey)
		}},
	}

	// The sweep already knows where to look.
	if fromSweep {
		steps = slices.DeleteFunc(steps, func(s discoveryStep) bool { return s.name != certIndexSource })
	}

	totalSteps := 0
	for _, s := range steps {
		if s.enabled {
			totalSteps++
		}
	}

	stepNum := 0
	for _, step := range steps {
		if ctx.Err() != nil {
			break
		}

		if step.enabled {
			stepNum++
			if !silent {
				fmt.Println()
				boldWhite.Printf("  [%d/%d] %s\n", stepNum, totalSteps, step.label)
			}
			ips, err := step.run()
			if err != nil {
				logWarn("%s error: %v", step.name, err)
			} else {
				logInfo("Found %s from %s.", count(len(ips), "IP"), step.name)
				addIPs(step.name, ips)
			}
		} else if !silent {
			// Show skipped API steps
			switch step.name {
			case certIndexSource:
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no lists on disk. Run unwaf --update-certs once (about 400 MB).")
			case "ViewDNS":
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no API key. Add viewdns=<key> to config.")
			case "SecurityTrails":
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no API key. Add securitytrails=<key> to config.")
			case "Censys":
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no API key. Add censys_token + censys_org_id to config.")
				dimWhite.Println("    Note: Censys API requires a paid license with an Organization ID.")
			case "Shodan":
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no API key. Add shodan_api_key=<key> to config.")
			case "DNSDB":
				fmt.Println()
				boldWhite.Printf("  [skip] %s\n", step.label)
				dimWhite.Println("    Skipped: no API key. Add dnsdb_api_key=<key> to config.")
			}
		}
	}

	known := map[string]Candidate{}
	for _, c := range opts.state.candidates(domain) {
		known[c.IP] = c
	}
	if len(known) > 0 {
		addIPs(earlierRun, mapKeys(known))
	}

	// Filter and deduplicate
	uniqueIPs := unique(allIPs)

	var candidates []Candidate
	checked := map[string]bool{}
	for _, ip := range uniqueIPs {
		if !isWAFIP(ip) && !isPrivateIP(ip) && !currentIPSet[ip] && !exclusions.ip(ip) {
			c := Candidate{IP: ip, Source: ipSources[ip], Name: nameOf(ip)}
			if c.Source == certIndexSource {
				c.CertPort = certPorts[ip]
			} else if c.Source == earlierRun {
				c.CertPort = known[ip].CertPort
			}
			candidates = append(candidates, c)
			checked[ip] = true
		}
	}

	sectionHeader("Summary")
	if n := dnsLost.Swap(0); n > 0 {
		logWarn("%d DNS lookups got no answer, so some candidates may be missing. Try another resolver.", n)
	}
	logInfo("Total IPs collected: %d", len(allIPs))
	logInfo("Unique IPs: %d", len(uniqueIPs))
	logInfo("After filtering WAF/CDN + current domain IPs: %s", count(len(candidates), "candidate"))
	jsonOut.CandidateIPs = len(candidates)
	jsonOut.Bypasses = []BypassResult{}

	if opts.listOnly {
		jsonOut.Candidates = candidates
		printCandidates(candidates, opts.jsonMode)
		return jsonOut
	}
	if len(candidates) == 0 {
		logError("No candidate IPs found. The origin does not show up in the sources used.")
		return jsonOut
	}

	// ── Port Scanning ──
	sectionHeader("Web Server Detection")
	if kept := dropReassigned(ctx, candidates, domain, opts); len(kept) < len(candidates) {
		logInfo("Leaving %s alone: no certificate for %s any more.", count(len(candidates)-len(kept), "server"), domain)
		candidates = kept
	}
	logInfo("Checking %s on ports %v...", count(len(candidates), "candidate IP"), webPorts)
	webServers := findWebServers(ctx, candidates, opts, "Scanning")
	logInfo("%d/%d IPs have a web server.", len(webServers), len(candidates))
	jsonOut.WebServers = len(webServers)

	// ── Verification ──
	var results []BypassResult
	if len(webServers) > 0 {
		sectionHeader("Origin Server Verification")
		logInfo("Asking %s for %s (threshold: %.0f%%)...", count(len(webServers), "web server"), domain, opts.threshold)
		results = verifyAll(ctx, ref, webServers, opts, "Verifying")
	}

	if opts.scanNeighbors && len(results) > 0 {
		sectionHeader("Neighbor Scanning (/24)")
		var confirmed []string
		for _, r := range results {
			confirmed = append(confirmed, r.IP)
		}
		var neighbors []Candidate
		for _, ip := range expandToNeighborhood(unique(confirmed)) {
			neighbors = append(neighbors, Candidate{IP: ip, Source: "Neighbor /24"})
		}
		logInfo("Scanning %d neighbor IPs from /24 subnets...", len(neighbors))
		servers := findWebServers(ctx, neighbors, opts, "Neighbor scan")
		logInfo("Found %s in neighbor IPs.", count(len(servers), "web server"))
		results = append(results, verifyAll(ctx, ref, servers, opts, "Verifying neighbors")...)
	}

	results = bestResults(results)

	// ── Proof ──
	if opts.prove && len(results) > 0 {
		sectionHeader("Proof")
		jsonOut.ProofNote = proveAll(ctx, ref, base, results, opts)
		results = bestResults(results)
	}

	if len(results) > 0 {
		lookupASNBatch(ctx, results, serviceClient)
	}
	if opts.state != nil {
		jsonOut.Gone = opts.state.compare(domain, results, checked, ref.Page != nil && ctx.Err() == nil)
	}
	jsonOut.Bypasses = results
	jsonOut.base = base
	if !opts.jsonMode {
		printResults(domain, results, jsonOut.Gone, opts.state != nil, ctx.Err() != nil)
	}
	return jsonOut
}
