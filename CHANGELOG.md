# Changelog

## v4.0.1

### Fixed

- `-h` and `--help` end with exit code 0. Running unwaf without a domain still ends with 1.

## v4.0.0

### New

- `--prove` sends the same harmless request through the WAF and straight to the server, and shows both answers. If the site refuses unknown parameters, it uses a header.
- `--sweep` starts from a domain and finds the subdomains that go through a WAF while another server has a certificate for them. It checks each one, including the servers that only show a wildcard certificate.
- `--report` writes the proven bypasses to a Markdown file, with the commands to repeat them, the impact and the fix.
- `--state` remembers the results and says what is new or gone since the last run. The exit code can be used in scheduled tasks.
- `--update-certs` downloads public lists of the certificates seen on the servers of AWS, Azure, Google Cloud, Oracle and DigitalOcean. There is a second source for when the first one fails or gets old. A download that is damaged or is not a list never replaces the previous one, and private addresses in it are ignored. Cloud addresses change hands, so a server from the lists gets no web request unless it still shows a certificate for the domain.
- `-H` adds headers, `--exclude` leaves out names, IPs or ranges, and `--list-only` shows the candidates without connecting to them.
- `-sb` and `-I` take your own lists of subdomains and IPs. By [@LaviruDilshan](https://github.com/LaviruDilshan).
- Sites that answer 401 or 404 on their home page can be checked too. Only servers with a certificate for the site count there, because those pages look the same everywhere.
- When the WAF does not show the page to unwaf, it compares with the last copy in the Wayback Machine.
- Mail servers, help desks and other third-party services are recognized and skipped.
- Each candidate shows the name that led to it.

### Fixed

- `example.co.uk` was cut to `co.uk`, so unwaf looked for servers of unrelated companies.
- The certificate and the `Server` header of a candidate were compared with the ones of the WAF, which lowered the score of the right servers.
- The name of the site was not sent in the TLS handshake, so a server with several sites could answer with another one.
- Redirects were followed to the public site. That hid real servers and could make unrelated ones look right.
- Two empty pages counted as identical.
- Servers behind Varnish, or hosted on another platform, were discarded as if they were the WAF.
- The WAF name could change between runs when a site had more than one.
- IPv6 candidates never worked.
- One of the built-in CloudFront ranges was too wide and hid about 590,000 ordinary AWS addresses in London and Hong Kong. The ranges of Cloudflare, CloudFront and Fastly now come from the lists they publish.
- Old certificates, with the name only in the common name, did not count as valid for the domain.
- An interrupted run said that there was no origin.
- DNS lookups were sent all at once, and the ones a home router dropped were taken as names that do not exist. They now go a few at a time, are tried again, and are reported if they fail.
- The port and certificate checks ignored `--proxy`, and an invalid proxy was silently replaced by a direct connection.
- `--rate-limit` did not count the port and certificate checks.

### Changed

- It needs Go 1.26 or later, and all the dependencies are up to date.
- The certificates of the APIs and of the downloads are now checked.
- In the JSON output, `cert_match` is now `cert_valid_for_domain`, `method` is gone, and results have `confidence` and `proof`.
- Tests run on every pull request.

## v3.0.0

### New

- Sources: AlienVault OTX, RapidDNS, HackerTarget, Wayback Machine, Shodan and DNSDB.
- Candidates are scored by page (60%), certificate (25%) and headers (15%).
- `--scan-neighbors` checks the /24 around each confirmed IP.
- Candidates that answer with headers of the WAF are discarded.
- Requests look like Chrome: TLS fingerprint, HTTP/2 and headers.
- `--json`, `-l` for a list of domains and `-o` to write to a file.
- `--timeout`, `--rate-limit` and `--proxy`.
- Favicon hash in the format Shodan uses (MMH3).
- ASN and organization of each confirmed IP.
- Requests are tried again after a 429 or 5xx.
- Cloudflare ranges are downloaded on each run, and IPv6 ranges were added.
- FortiWeb, Radware, Azure Front Door, Google Cloud Armor, Vercel and Netlify are recognized.

## v2.0.0

### New

- Sources: MX records, common subdomains, crt.sh and Censys.
- Candidates are asked for the site by name, so servers with several sites answer with the right one.
- unwaf checks first that the domain is behind a WAF, and says which one.
- WAF and CDN addresses, and the current IPs of the domain, are left out.
- It checks 8 web ports.
- MD5 and SHA256 of the favicon, to search in Shodan or Censys.
- `-q` prints only the IPs, `-t` sets the threshold, `-w` the workers and `-v` shows every lookup.
- It accepts full URLs as well as domains.

### Changed

- Results include a `curl` command to check them.
- The config file accepts comments, and only its owner can read it.
