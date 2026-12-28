package main

// BypassResult holds a candidate that answers as the site without the WAF.
type BypassResult struct {
	IP           string  `json:"ip"`
	Port         int     `json:"port"`
	Confidence   string  `json:"confidence"`
	Proof        *Proof  `json:"proof,omitempty"`
	Similarity   float64 `json:"similarity"`
	StatusCode   int     `json:"status_code,omitempty"`
	CertValid    bool    `json:"cert_valid_for_domain"`
	CertOriginCA bool    `json:"cert_cloudflare_origin_ca,omitempty"`
	HeaderMatch  float64 `json:"header_match,omitempty"`
	OverallScore float64 `json:"overall_score"`
	Source       string  `json:"source"`
	ASN          string  `json:"asn,omitempty"`
	ASNOrg       string  `json:"asn_org,omitempty"`
	New          bool    `json:"new,omitempty"` // with --state: not there, or not proven, in the last run

	// sharedError is set when the server gives the same error to any name, so a
	// test request would prove nothing.
	sharedError bool
}

// Candidate is an address that may be the origin, and where it came from.
type Candidate struct {
	IP     string `json:"ip"`
	Source string `json:"source"`
	Name   string `json:"name,omitempty"`
	// CertPort is set for the servers of the certificate index: the only port
	// worth trying there.
	CertPort int `json:"-"`
}

type webServerResult struct {
	Candidate
	Ports []int
}

// Config holds API keys loaded from the config file.
type Config struct {
	ViewDNS        string `json:"viewdns"`
	SecurityTrails string `json:"securitytrails"`
	CensysToken    string `json:"censys_token"`
	CensysOrgID    string `json:"censys_org_id"`
	OTXAPIKey      string `json:"otx_api_key"`
	ShodanAPIKey   string `json:"shodan_api_key"`
	DNSDBAPIKey    string `json:"dnsdb_api_key"`
}

// JSONOutput is the top-level structure for --json output.
type JSONOutput struct {
	Version       string         `json:"version"`
	Timestamp     string         `json:"timestamp"`
	Domain        string         `json:"domain"`
	WAFDetected   bool           `json:"waf_detected"`
	WAFName       string         `json:"waf_name"`
	CurrentIPs    []string       `json:"current_ips"`
	FaviconMD5    string         `json:"favicon_md5,omitempty"`
	FaviconSHA256 string         `json:"favicon_sha256,omitempty"`
	FaviconMMH3   int32          `json:"favicon_mmh3,omitempty"`
	CandidateIPs  int            `json:"candidate_ips"`
	WebServers    int            `json:"web_servers"`
	Candidates    []Candidate    `json:"candidates,omitempty"`
	Bypasses      []BypassResult `json:"bypasses"`
	ProofNote     string         `json:"proof_note,omitempty"`
	Gone          []string       `json:"gone,omitempty"` // with --state: servers that no longer answer as the site
	Sources       map[string]int `json:"sources"`

	base string // address of the public site
}

// CrtShEntry represents a crt.sh JSON response entry.
type CrtShEntry struct {
	NameValue string `json:"name_value"`
}
