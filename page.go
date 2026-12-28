package main

import (
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

const maxBodySize = 2 << 20

// page is what gets compared between the public site and a candidate.
type page struct {
	Status int
	Header http.Header
	Title  string
	Words  map[string]int
	Assets map[string]int
	words  int
}

// parsePage extracts the title, the visible words and the paths of the
// resources a page loads. Scripts and styles are left out: nonces, tokens and
// whatever the edge injects would make two copies of the same page differ.
func parsePage(r io.Reader, status int, header http.Header) *page {
	p := &page{Status: status, Header: header, Words: map[string]int{}, Assets: map[string]int{}}
	r = io.LimitReader(r, maxBodySize)
	if cr, err := charset.NewReader(r, header.Get("Content-Type")); err == nil {
		r = cr
	}
	z := html.NewTokenizer(r)
	inside := ""
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return p
		}
		tok := z.Token()
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			if tt == html.StartTagToken && (tok.Data == "script" || tok.Data == "style" || tok.Data == "title") {
				inside = tok.Data
			}
			if tok.Data == "script" || tok.Data == "link" || tok.Data == "img" {
				for _, a := range tok.Attr {
					if a.Key == "src" || a.Key == "href" {
						if path := assetPath(a.Val); path != "" {
							p.Assets[path]++
						}
					}
				}
			}
		case html.EndTagToken:
			if tok.Data == inside {
				inside = ""
			}
		case html.TextToken:
			switch inside {
			case "script", "style":
			case "title":
				p.Title += strings.TrimSpace(tok.Data)
			default:
				for _, w := range strings.Fields(tok.Data) {
					p.Words[strings.ToLower(w)]++
					p.words++
				}
			}
		}
	}
}

func assetPath(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "data" || u.Path == "" || u.Path == "/" || strings.HasPrefix(u.Path, "/cdn-cgi/") {
		return ""
	}
	return u.Path
}

// dice returns the overlap of two bags of strings, from 0 to 1.
func dice(a, b map[string]int) float64 {
	common, total := 0, 0
	for k, n := range a {
		total += n
		common += min(n, b[k])
	}
	for _, n := range b {
		total += n
	}
	if total == 0 {
		return 0
	}
	return 2 * float64(common) / float64(total)
}

// comparePages returns how much two pages look alike, from 0 to 1. ok is false
// when there is not enough content to tell, such as two empty responses.
func comparePages(a, b *page) (score float64, ok bool) {
	weight := 0.0
	if a.words >= 5 || b.words >= 5 {
		score += 0.50 * dice(a.Words, b.Words)
		weight += 0.50
	}
	if len(a.Assets) >= 2 || len(b.Assets) >= 2 {
		score += 0.35 * dice(a.Assets, b.Assets)
		weight += 0.35
	}
	if weight == 0 {
		return 0, false
	}
	if a.Title != "" || b.Title != "" {
		if a.Title == b.Title {
			score += 0.15
		}
		weight += 0.15
	}
	return score / weight, true
}

// isAnswer tells whether a response comes from the application. Login prompts
// and APIs answer 401 or 404 on their home page, and that is their real page.
func (p *page) isAnswer() bool {
	return !isBlockPage(p) && (p.Status < 400 || p.isBare())
}

// isBare tells whether an answer is an error page that many servers share, so
// looking the same proves nothing on its own.
func (p *page) isBare() bool { return p.Status == 401 || p.Status == 404 }

// blockTitles are the titles of well-known block and challenge pages.
var blockTitles = []string{
	"just a moment", "attention required", "access denied", "request rejected",
	"sucuri website firewall", "ddos-guard", "403 forbidden", "error 1020",
}

// isBlockPage tells whether a response is a WAF refusing or challenging the
// request instead of the page that was asked for.
func isBlockPage(p *page) bool {
	if strings.Contains(p.Header.Get("Cf-Mitigated"), "challenge") {
		return true
	}
	switch p.Status {
	case 401, 404:
		return false
	case 403, 406, 429, 501, 503, 999:
		return true
	}
	title := strings.ToLower(p.Title)
	for _, t := range blockTitles {
		if strings.HasPrefix(title, t) {
			return true
		}
	}
	return false
}
