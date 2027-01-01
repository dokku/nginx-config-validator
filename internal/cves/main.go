// Command cves writes data/cves.json from nginx.org's security advisories page.
//
//	curl -sL https://nginx.org/en/security_advisories.html | go run ./internal/cves -out data/cves.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
)

var (
	entryPattern = regexp.MustCompile(`(?s)<li><p>(.*?)</p></li>`)
	breakPattern = regexp.MustCompile(`(?i)<br\s*/?>`)
	linkPattern  = regexp.MustCompile(`(?s)<a\s+href="([^"]*)"[^>]*>(.*?)</a>`)
	tagPattern   = regexp.MustCompile(`<[^>]+>`)
	cvePattern   = regexp.MustCompile(`^CVE-\d{4}-\d+$`)
	rangePattern = regexp.MustCompile(`^\d+(\.\d+)+(-\d+(\.\d+)+)?$`)
	fixedPattern = regexp.MustCompile(`^\d+(\.\d+)+\+$`)
)

func main() {
	out := flag.String("out", "data/cves.json", "the file to write")
	flag.Parse()

	page, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cves, err := parse(string(page))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	encoded, err := json.MarshalIndent(cves, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(encoded, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// parse reads every advisory on the page. Ranges for nginx/Windows only are left out, as are advisories that name
// no release range, such as one listed as affecting every release with no fix. A page with no advisory is an error,
// so a changed layout is not written as an empty table.
func parse(page string) ([]data.CVE, error) {
	cves := []data.CVE{}
	for _, match := range entryPattern.FindAllStringSubmatch(page, -1) {
		cve, ok, err := parseEntry(match[1])
		if err != nil {
			return nil, err
		}
		if ok {
			cves = append(cves, cve)
		}
	}
	if len(cves) == 0 {
		return nil, fmt.Errorf("no advisory found on the page")
	}
	sort.SliceStable(cves, func(i, j int) bool { return cves[i].ID < cves[j].ID })
	return cves, nil
}

// parseEntry reads one advisory: its title, links, severity, and vulnerable and not vulnerable releases
func parseEntry(entry string) (data.CVE, bool, error) {
	cve := data.CVE{Vulnerable: []string{}}
	parts := breakPattern.Split(entry, -1)
	cve.Title = text(parts[0])

	for _, part := range parts[1:] {
		plain := text(part)
		switch {
		case strings.HasPrefix(plain, "Severity:"):
			cve.Severity = strings.TrimSpace(strings.TrimPrefix(plain, "Severity:"))
		case strings.HasPrefix(plain, "Not vulnerable:"):
			for _, item := range list(strings.TrimPrefix(plain, "Not vulnerable:")) {
				if fixedPattern.MatchString(item) {
					cve.NotVulnerable = append(cve.NotVulnerable, item)
				}
			}
		case strings.HasPrefix(plain, "Vulnerable:"):
			for _, item := range list(strings.TrimPrefix(plain, "Vulnerable:")) {
				if !rangePattern.MatchString(item) {
					continue
				}
				if err := checkRange(item); err != nil {
					return cve, false, fmt.Errorf("%s: %w", cve.Title, err)
				}
				cve.Vulnerable = append(cve.Vulnerable, item)
			}
		default:
			for _, link := range linkPattern.FindAllStringSubmatch(part, -1) {
				label := text(link[2])
				switch {
				case cvePattern.MatchString(label):
					cve.ID = label
				case label == "Advisory" && cve.Advisory == "":
					cve.Advisory = html.UnescapeString(link[1])
				}
			}
		}
	}

	if cve.ID == "" || len(cve.Vulnerable) == 0 {
		return cve, false, nil
	}
	return cve, true, nil
}

// checkRange checks that the releases of a range parse
func checkRange(item string) error {
	for _, version := range strings.Split(item, "-") {
		if _, err := directives.ParseVersion(version); err != nil {
			return err
		}
	}
	return nil
}

// list splits a comma separated list of releases
func list(value string) []string {
	items := []string{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// text returns the plain text of an HTML fragment
func text(fragment string) string {
	return strings.TrimSpace(html.UnescapeString(tagPattern.ReplaceAllString(fragment, "")))
}
