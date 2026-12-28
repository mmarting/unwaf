# unwaf

[![Go Version](https://img.shields.io/github/go-mod/go-version/mmarting/unwaf)](https://go.dev/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

unwaf finds the server behind a WAF or CDN and proves whether it can be reached without it.

It collects candidate IPs from public sources, asks each one for the site by its real name and compares the answer with the public page. With `--prove`, it also sends the same harmless request both ways:

```
  ✓ WAF BYPASS PROVEN
  Origin:       192.0.2.10 port 443
  Request:      GET /?unwaf_test=%3Cscript%3Ealert%281%29%3C%2Fscript%3E
    via WAF:    HTTP 403
    to origin:  HTTP 200
```

Finding the candidates is passive. Checking them is not: unwaf connects to those servers. Use it only where you have permission.

It started as the steps of [this LinkedIn post](https://www.linkedin.com/posts/martinmarting_bugbounty-bugbountytips-pentesting-activity-7217385665729093632-oZEP). Changes between versions are in the [changelog](CHANGELOG.md).

## Install

With Go 1.26 or later:

```sh
go install github.com/mmarting/unwaf@latest
```

## Usage

Check one domain. No API keys needed:

```sh
unwaf -d example.com --prove
```

Start from the main domain and find the exposed subdomains. The certificate lists are downloaded once, about 400 MB:

```sh
unwaf --update-certs
unwaf -d example.com --sweep --prove
```

Stay inside the rules of a bug bounty program. The first command shows the candidates without connecting to them:

```sh
unwaf -d example.com --list-only --exclude "status.example.com,*staging*.example.com"
unwaf -d example.com --prove --rate-limit 5 -H "X-Bug-Bounty: user" --exclude "status.example.com,*staging*.example.com"
```

If the WAF does not show the page to unwaf, save it from your browser and use it as the reference:

```sh
unwaf -d example.com -s page.html
```

Use it with other tools:

```sh
unwaf -q -d example.com | httpx -silent
unwaf -d example.com --json | jq '.bypasses[].ip'
unwaf -l domains.txt --json -o results.json
```

## How it works

1. Resolves the domain and checks that it is behind a WAF or CDN.
2. Fetches the public page. If the WAF does not allow it, uses the last copy in the Wayback Machine.
3. Collects candidate IPs from the sources below.
4. Drops the addresses of WAFs and CDNs, the ones the domain already uses, third-party services such as mail or help desks, and whatever you `--exclude`.
5. Looks for a web server on 8 common ports.
6. Asks each server for the site, with its name in the TLS handshake and in the `Host` header, and scores the answer: page (60%), certificate (25%) and headers set by the application (15%). What cannot be measured does not count against the server.
7. With `--prove`, sends the servers a request that the WAF has just blocked.

Each result is `proven`, or has `high`, `medium` or `low` confidence.

### Sweep

`--sweep` collects the subdomains of a domain, keeps the ones that go through a WAF and looks for them in the certificates seen on the servers of the big clouds. If another server has a certificate for one of them, it is checked like any other candidate.

About half of those servers only show a wildcard certificate (`*.example.com`), which does not say what they host. unwaf asks them for the names they could have and keeps the ones that answer with the page of the site. `--sweep-limit` sets how many combinations it tries.

A server that gives the same error page to any name does not count, even if its certificate is right.

### Report

`--report report.md` writes the proven bypasses to a file, with the `curl` commands to repeat them, the impact and the fix. Read it before you send it: unwaf does not know the rules of the program or what the site is worth.

### Monitoring

`--state` keeps the results between runs and compares them. It also goes back to the servers it already knew, so it tells you when one is closed.

| Exit code | Meaning |
|---|---|
| `0` | Nothing new |
| `3` | A new server, or one that is now proven |
| `1` | Something could not be checked |

For example, every Monday at 7:00, with an email only when there is something new:

```sh
0 7 * * 1  unwaf -d example.com --sweep --prove --state $HOME/example.json -q > $HOME/new.txt; [ $? -eq 3 ] && mail -s "New way around the WAF" you@example.com < $HOME/new.txt
```

With `-q` it prints only the new addresses. With `--json` they have `"new": true`.

## Sources

| Source | Needs |
|---|---|
| SPF and MX records | |
| Common subdomains, or your own list with `-sb` | |
| [crt.sh](https://crt.sh/), [RapidDNS](https://rapiddns.io/), [HackerTarget](https://hackertarget.com/), Wayback Machine | |
| Certificates seen in AWS, Azure, Google Cloud, Oracle and DigitalOcean, with [public lists](#certificate-lists) | `--update-certs` once |
| AlienVault OTX | Works without a key, with lower limits |
| SecurityTrails, ViewDNS, DNSDB | API key, with a free plan |
| Shodan | API key with a membership |
| Censys | API key of a paid plan |
| Your own list of IPs with `-I` | |

unwaf also shows the hashes of the favicon, to search for it in Shodan or Censys by hand.

The API keys go in `$HOME/.unwaf.conf`. unwaf creates it on the first run, with a comment next to each key that says where to get it.

### Certificate lists

`--update-certs` downloads the lists of [kaeferjaeger.gay](https://kaeferjaeger.gay/). If they fail, or are more than 30 days old, it adds the ones of [trickest/cloud](https://github.com/trickest/cloud), which cover AWS and Google Cloud.

You can add your own. Leave a `.txt.gz` file in the folder that `--update-certs` shows, with one server per line:

```
192.0.2.10:443 -- [example.com www.example.com]
```

The lists are text, and nothing in them is run. unwaf keeps the previous one if a download is damaged or is not a list, ignores private addresses, and sends no web request to a server unless it still shows a certificate for your domain. Nobody signs these lists, though, so look at the results before you act on them.

## Options

| Flag | What it does | Default |
|---|---|---|
| `-d`, `--domain` | Domain to check | |
| `-l`, `--list` | File with domains, one per line | |
| `--sweep` | Find the exposed subdomains of the domain and check them all | |
| `--sweep-limit` | Combinations of name and wildcard server to try. `0` skips those servers | `1000` |
| `--prove` | Send the same test request through the WAF and to the server | |
| `--report` | Write the proven bypasses to a Markdown file. Implies `--prove` | |
| `--state` | Remember the results in a file and say what is new | |
| `--update-certs` | Download the certificate lists | |
| `-H`, `--header` | Extra header for every request to the site and the candidates. Can be repeated | |
| `--exclude` | Names, IPs or ranges to leave alone, separated by commas | |
| `--rate-limit` | Requests and connections per second. `0` is unlimited | `0` |
| `--list-only` | List the candidates without connecting to them | |
| `--include-third-party` | Also check servers of known third-party services | |
| `-sb`, `--subdomains` | File with your own subdomains | |
| `-I`, `--ip-list` | File with your own IPs | |
| `-s`, `--source` | HTML file to use as the reference page | |
| `-t`, `--threshold` | Minimum score, in percent | `60` |
| `--scan-neighbors` | Check the /24 around each confirmed IP | |
| `--proxy` | Proxy for all connections (`http://` or `socks5://`). DNS lookups are made locally | |
| `--timeout` | HTTP timeout, in seconds | `10` |
| `-w`, `--workers` | Checks at the same time | `50` |
| `--json` | Results as JSON | |
| `-o`, `--output` | Write the results to a file | |
| `-q`, `--quiet` | Print only the IPs | |
| `-v`, `--verbose` | Show every lookup | |
| `-c`, `--config` | Config file | `$HOME/.unwaf.conf` |
| `--version` | Print the version | |
| `-h`, `--help` | Print the help | |

## Closing the bypass

- Let only the WAF connect to the server, or use a tunnel so that it has no public address.
- With Cloudflare, filtering by address is not enough. All its customers share the same addresses, and a Worker in any account can reach your server from them, as [cdn-proxy](https://github.com/RyanJarv/cdn-proxy), [Certitude](https://certitude.consulting/en/blog/using-cloudflare-to-bypass-cloudflare) and [Profero](https://profero.io/blog/cloudflare-workers-waf-bypass/) have shown. Add [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with your own certificate.
- Change the address of the server afterwards. The old one is already in public lists.

## Author

**Martín Martín**

- Web: [mmartin.me](https://mmartin.me/)
- LinkedIn: [martinmarting](https://www.linkedin.com/in/martinmarting/)

## License

[GPL v3](LICENSE.md)
