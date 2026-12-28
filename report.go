package main

import (
	"fmt"
	"os"
	"strings"
)

// writeReport writes the proven bypasses as Markdown, ready to be reviewed and
// sent. Anything weaker is left out: a guess is not a finding.
func writeReport(file string, outputs []*JSONOutput) (int, error) {
	var b strings.Builder
	n := 0
	for _, o := range outputs {
		if o == nil {
			continue
		}
		var proven []BypassResult
		for _, r := range o.Bypasses {
			if r.Confidence == confProven && r.Proof != nil {
				proven = append(proven, r)
			}
		}
		if len(proven) == 0 {
			continue
		}
		if n > 0 {
			b.WriteString("\n---\n\n")
		}
		reportSite(&b, o, proven)
		n++
	}
	if n == 0 {
		return 0, nil
	}
	return n, os.WriteFile(file, []byte(b.String()), 0o600)
}

func reportSite(b *strings.Builder, o *JSONOutput, proven []BypassResult) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	waf := o.WAFName
	if waf == "" {
		waf = "the WAF"
	}
	first := proven[0]

	p("# WAF bypass: the origin of %s is reachable from the internet\n", o.Domain)
	p("## Summary\n")
	p("`%s` is published through %s, but the server behind it also answers to anyone who connects to its address. A request that %s blocks is served when it is sent straight to that server.\n", o.Domain, waf, waf)
	p("| Server | Same request through the WAF | Straight to the server |")
	p("|---|---|---|")
	for _, r := range proven {
		p("| `%s:%d` | %s | %s |", r.IP, r.Port, statusText(r.Proof.WAFStatus), statusText(r.Proof.OriginStatus))
	}

	p("\n## Steps to reproduce\n")
	p("The test text goes in a %s with a made-up name, on the home page. It attacks nothing: it only shows whether the WAF is in the way.\n", first.Proof.blocked.where())
	p("1. A normal request through the WAF gets an answer (%s):\n", statusText(first.Proof.PlainStatus))
	p("```sh\n%s\n```\n", curlCommand(o.base, "", first.Proof.blocked, "hello"))
	p("2. The same request with a test text is blocked (%s):\n", statusText(first.Proof.WAFStatus))
	p("```sh\n%s\n```\n", curlCommand(o.base, "", first.Proof.blocked, first.Proof.blocked.Value))
	p("3. Sent straight to the server, that request is served (%s):\n", statusText(first.Proof.OriginStatus))
	p("```sh\n%s\n```\n", curlCommand(siteURL(o.Domain, first.Port, ""), resolveTo(o.Domain, first), first.Proof.blocked, first.Proof.blocked.Value))
	if len(proven) > 1 {
		p("The other servers in the table behave the same way: change the address and the port in the last command.\n")
	}
	if len(extraHeaders) > 0 {
		var names []string
		for _, h := range extraHeaders {
			names = append(names, "`"+h[0]+"`")
		}
		p("The tests were sent with these extra headers, which are not in the commands: %s.\n", strings.Join(names, ", "))
	}

	p("## Why this server is the origin\n")
	for _, r := range proven {
		p("- `%s:%d`: found through %s.%s%s", r.IP, r.Port, r.Source, reportContent(r), reportCert(r))
	}

	p("\n## Impact\n")
	p("Whatever %s does for this site can be skipped by connecting to the server: attack filtering, rate limits, bot protection, blocked addresses and access rules set there. It also exposes the server to denial of service attacks that the WAF would absorb.\n", waf)
	p("This does not show a vulnerability in the application. It means that, if there is one, the WAF does not stand in the way.\n")

	p("## Recommendation\n")
	p("1. Accept web traffic only from the WAF, in the firewall or security group of the server, or publish it through a tunnel so that it needs no public address.")
	if waf == "Cloudflare" {
		p("2. Do not rely only on Cloudflare's address ranges, because all its customers share them. Add [Authenticated Origin Pulls](%s) with your own certificate.", "https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/")
	} else {
		p("2. If other customers of the same provider share its addresses, make the server check a secret header or a client certificate too.")
	}
	p("3. Change the address of the server afterwards: the current one can be found in public sources.")
	p("4. Repeat the last command to check the fix. The connection should fail.\n")
	p("_Checked on %s with [unwaf](https://github.com/mmarting/unwaf) %s._", o.Timestamp, o.Version)
}

func (b blockedProbe) where() string {
	if b.Carrier == inHeader {
		return "header"
	}
	return "parameter"
}

func reportContent(r BypassResult) string {
	if r.StatusCode == 401 || r.StatusCode == 404 {
		return fmt.Sprintf(" It gives the same answer as the public site (%s).", statusText(r.StatusCode))
	}
	if r.Similarity > 0 {
		return fmt.Sprintf(" Its page is %.0f%% like the public one.", r.Similarity)
	}
	return ""
}

func reportCert(r BypassResult) string {
	switch {
	case r.CertOriginCA:
		return " Its certificate is for this site and was issued by Cloudflare Origin CA."
	case r.CertValid:
		return " Its certificate is for this site."
	}
	return ""
}

// curlCommand writes the request so that anyone can repeat it. With resolve, it
// goes straight to a server under the name of the site.
func curlCommand(base, resolve string, b blockedProbe, value string) string {
	args := []string{"curl", "-sk", "-o", "/dev/null", "-w", `'%{http_code}\n'`, "-A", "'Mozilla/5.0'"}
	if resolve != "" {
		args = append(args, "--resolve", shellQuote(resolve))
	}
	for _, h := range b.Carrier.headers(value) {
		args = append(args, "-H", shellQuote(h[0]+": "+h[1]))
	}
	return strings.Join(append(args, shellQuote(base+b.Carrier.path(value))), " ")
}

func resolveTo(domain string, r BypassResult) string {
	ip := r.IP
	if strings.Contains(ip, ":") {
		ip = "[" + ip + "]"
	}
	return fmt.Sprintf("%s:%d:%s", domain, r.Port, ip)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
