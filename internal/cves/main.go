// Command cves writes data/cves.json from nginx.org's security advisories page.
//
//	curl -sL https://nginx.org/en/security_advisories.html | go run ./internal/cves -out data/cves.json
//
// It fails rather than drop data: on any release item, label or link it does not recognise, on an advisory with more
// than one CVE, on text with control characters, and when the page yields fewer advisories than the table it replaces.
package main

import (
	"encoding/json"
	"errors"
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
	entryPattern   = regexp.MustCompile(`(?s)<li><p>(.*?)</p></li>`)
	breakPattern   = regexp.MustCompile(`(?i)<br\s*/?>`)
	linkPattern    = regexp.MustCompile(`(?s)<a\s+href="([^"]*)"[^>]*>(.*?)</a>`)
	tagPattern     = regexp.MustCompile(`<[^>]+>`)
	spacePattern   = regexp.MustCompile(`[\s\x{00a0}]+`)
	patchNote      = regexp.MustCompile(`^(\(for [0-9.,\- ]+\) ?)*$`)
	cvePattern     = regexp.MustCompile(`^CVE-\d{4}-\d+$`)
	rangePattern   = regexp.MustCompile(`^\d+(\.\d+)+(-\d+(\.\d+)+)?$`)
	windowsPattern = regexp.MustCompile(`^nginx/Windows \d+(\.\d+)+(-\d+(\.\d+)+)?$`)
	fixedPattern   = regexp.MustCompile(`^\d+(\.\d+)+\+$`)
)

// otherLinks are the labels of links an advisory may carry besides its CVE and advisory links
var otherLinks = regexp.MustCompile(`^(The patch|pgp|VU#\d+|CORE-\d+-\d+)$`)

func main() {
	out := flag.String("out", "data/cves.json", "the file to write")
	flag.Parse()

	if err := run(os.Stdin, *out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run parses the page and writes the table, refusing a table with fewer advisories than the one it replaces
func run(r io.Reader, out string) error {
	page, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	cves, err := parse(string(page))
	if err != nil {
		return err
	}

	previous, err := os.ReadFile(out)
	switch {
	case err == nil:
		var old []data.CVE
		if err := json.Unmarshal(previous, &old); err != nil {
			return fmt.Errorf("%s: %w", out, err)
		}
		if len(cves) < len(old) {
			return fmt.Errorf("the page yields %d advisories, fewer than the %d in %s", len(cves), len(old), out)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}

	encoded, err := json.MarshalIndent(cves, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(encoded, '\n'), 0o644)
}

// parse reads every advisory on the page. Ranges for nginx/Windows only are left out, as are advisories listed as
// affecting every release with no fix, and advisories with no CVE that affect only nginx/Windows. A page with no
// advisory is an error, so a changed layout is not written as an empty table.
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
	title, err := text(parts[0])
	if err != nil {
		return cve, false, err
	}
	cve.Title = title
	fail := func(format string, args ...any) (data.CVE, bool, error) {
		return cve, false, fmt.Errorf("%s: %s", cve.Title, fmt.Sprintf(format, args...))
	}

	every := false
	for _, part := range parts[1:] {
		plain, err := text(part)
		if err != nil {
			return fail("%v", err)
		}
		switch {
		case strings.HasPrefix(plain, "Severity:"):
			cve.Severity = strings.TrimSpace(strings.TrimPrefix(plain, "Severity:"))
			if !data.KnownSeverity(cve.Severity) {
				return fail("unknown severity %q", cve.Severity)
			}
		case strings.HasPrefix(plain, "Not vulnerable:"):
			for _, item := range list(strings.TrimPrefix(plain, "Not vulnerable:")) {
				switch {
				case fixedPattern.MatchString(item):
					if err := checkVersions(strings.TrimSuffix(item, "+")); err != nil {
						return fail("%v", err)
					}
					cve.NotVulnerable = append(cve.NotVulnerable, item)
				case item == "none":
				default:
					return fail("unrecognised not vulnerable item %q", item)
				}
			}
		case strings.HasPrefix(plain, "Vulnerable:"):
			for _, item := range list(strings.TrimPrefix(plain, "Vulnerable:")) {
				switch {
				case rangePattern.MatchString(item):
					if err := checkVersions(item); err != nil {
						return fail("%v", err)
					}
					cve.Vulnerable = append(cve.Vulnerable, item)
				case windowsPattern.MatchString(item):
				case item == "all":
					every = true
				default:
					return fail("unrecognised vulnerable item %q", item)
				}
			}
		default:
			rest, err := text(linkPattern.ReplaceAllString(part, ""))
			if err != nil {
				return fail("%v", err)
			}
			if !patchNote.MatchString(rest) {
				return fail("unrecognised line %q", plain)
			}
			for _, link := range linkPattern.FindAllStringSubmatch(part, -1) {
				label, err := text(link[2])
				if err != nil {
					return fail("%v", err)
				}
				switch {
				case cvePattern.MatchString(label):
					if cve.ID != "" {
						return fail("more than one CVE: %s and %s", cve.ID, label)
					}
					cve.ID = label
				case label == "Advisory":
					if cve.Advisory != "" {
						return fail("more than one advisory link")
					}
					cve.Advisory = html.UnescapeString(link[1])
					if !strings.HasPrefix(cve.Advisory, "https://") {
						return fail("advisory link %q is not https", cve.Advisory)
					}
				case otherLinks.MatchString(label):
				default:
					return fail("unrecognised link %q", label)
				}
			}
		}
	}

	switch {
	case every && len(cve.Vulnerable) == 0:
		return cve, false, nil
	case cve.ID == "" && len(cve.Vulnerable) > 0:
		return fail("no CVE for an advisory that affects nginx outside Windows")
	case cve.ID == "" || len(cve.Vulnerable) == 0:
		return cve, false, nil
	}
	return cve, true, nil
}

// checkVersions checks that the releases of a range or a single release parse
func checkVersions(item string) error {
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

// text returns the plain text of an HTML fragment with whitespace collapsed; control characters are an error
func text(fragment string) (string, error) {
	plain := html.UnescapeString(tagPattern.ReplaceAllString(fragment, ""))
	plain = strings.TrimSpace(spacePattern.ReplaceAllString(plain, " "))
	if data.HasControl(plain) {
		return "", fmt.Errorf("text %q has control characters", plain)
	}
	return plain, nil
}
