package main

import (
	"strings"
	"sync"
)

// thirdParties are services that companies point their own names at. The server
// behind mail.example.com can belong to a mail provider: it is not the origin,
// and the permission to test example.com does not cover it.
var thirdParties = map[string]string{
	"sendgrid.net": "SendGrid", "mailjet.com": "Mailjet", "mailgun.org": "Mailgun", "mandrillapp.com": "Mailchimp",
	"mcsv.net": "Mailchimp", "sparkpostmail.com": "SparkPost", "braze.com": "Braze", "appboy.com": "Braze",
	"klaviyomail.com": "Klaviyo", "exacttarget.com": "Salesforce", "salesforce.com": "Salesforce", "force.com": "Salesforce",
	"pardot.com": "Salesforce", "mktoweb.com": "Marketo", "hubspot.net": "HubSpot", "hs-sites.com": "HubSpot",
	"zendesk.com": "Zendesk", "freshdesk.com": "Freshdesk", "intercom.help": "Intercom", "helpscoutdocs.com": "Help Scout",
	"statuspage.io": "Statuspage", "stspg-customer.com": "Statuspage", "atlassian.net": "Atlassian", "readme.io": "ReadMe",
	"gitbook.io": "GitBook", "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "webflow.io": "Webflow",
	"wpengine.com": "WP Engine", "wordpress.com": "WordPress.com", "squarespace.com": "Squarespace", "wixdns.net": "Wix",
	"myshopify.com": "Shopify", "bigcommerce.com": "BigCommerce", "unbouncepages.com": "Unbounce", "instapage.com": "Instapage",
	"dnsdelegation.io": "Criteo", "omtrdc.net": "Adobe", "adobedc.net": "Adobe", "branch.io": "Branch", "bnc.lt": "Branch",
	"appsflyersdk.com": "AppsFlyer", "outlook.com": "Microsoft 365", "office.com": "Microsoft 365", "lync.com": "Microsoft 365",
	"google.com": "Google", "googlehosted.com": "Google", "greenhouse.io": "Greenhouse", "lever.co": "Lever",
	"workable.com": "Workable", "okta.com": "Okta", "auth0.com": "Auth0", "uservoice.com": "UserVoice",
}

// edgeNames are the names a WAF or CDN gives to its own entry points. Some
// customers bring their own addresses, so the IP alone does not show it.
var edgeNames = map[string]string{
	"cdn.cloudflare.net": "Cloudflare", "cloudfront.net": "AWS CloudFront", "akamaiedge.net": "Akamai",
	"edgekey.net": "Akamai", "edgesuite.net": "Akamai", "akamai.net": "Akamai", "fastly.net": "Fastly",
	"fastlylb.net": "Fastly", "incapdns.net": "Imperva", "impervadns.net": "Imperva", "sucuri.net": "Sucuri",
	"azurefd.net": "Azure Front Door", "azureedge.net": "Azure CDN",
}

func thirdParty(name string) string { return lookupSuffix(thirdParties, name) }

func edgeOf(name string) string { return lookupSuffix(edgeNames, name) }

func lookupSuffix(list map[string]string, name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for name != "" {
		if p, ok := list[name]; ok {
			return p
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return ""
		}
		name = rest
	}
	return ""
}

// includeThirdParty is set by --include-third-party.
var includeThirdParty bool

// foundNames remembers which name led to each address, for the output.
var foundNames = struct {
	sync.Mutex
	byIP map[string]string
}{byIP: map[string]string{}}

func nameOf(ip string) string {
	foundNames.Lock()
	defer foundNames.Unlock()
	return foundNames.byIP[ip]
}

// noteName keeps the name of an address, and its real name when it is an alias.
func noteName(name, target string, addrs []string) {
	label := name
	if target != "" && target != name {
		label += " → " + target
	}
	foundNames.Lock()
	defer foundNames.Unlock()
	for _, a := range addrs {
		if _, ok := foundNames.byIP[a]; !ok {
			foundNames.byIP[a] = label
		}
	}
}
