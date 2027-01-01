package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

const page = `<ul>
<li><p>Use-after-free when discarding request body<br><a href="https://my.f5.com/manage/s/article/K1">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-137663">CVE-2026-137663</a><br>Not vulnerable: 1.31.11+, 1.30.9+<br>Vulnerable: 0.8.21-1.31.10</p></li>
<li><p>Excessive memory usage in HTTP/2<br><a href="/download/patch.txt">The patch</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2019-9511">CVE-2019-9511</a><br>Severity: medium<br>Not vulnerable: 1.17.3+, 1.16.1+<br>Vulnerable: 1.9.5-1.17.2, 1.25.3</p></li>
<li><p>An error log data are not sanitized<br><a href="https://www.cve.org/CVERecord?id=CVE-2009-4487">CVE-2009-4487</a><br>Not vulnerable: none<br>Vulnerable: all</p></li>
<li><p>Vulnerabilities with Windows directory aliases<br><a href="https://www.cve.org/CVERecord?id=CVE-2011-4963">CVE-2011-4963</a><br>Not vulnerable: 1.3.1+, 1.2.1+<br>Vulnerable: nginx/Windows 0.7.52-1.3.0</p></li>
</ul>`

func TestParse(t *testing.T) {
	cves, err := parse(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(cves) != 2 {
		t.Fatalf("got %d advisories, want 2: %+v", len(cves), cves)
	}
	first, second := cves[0], cves[1]
	if first.ID != "CVE-2019-9511" || first.Severity != "medium" || first.Advisory != "" ||
		strings.Join(first.Vulnerable, " ") != "1.9.5-1.17.2 1.25.3" || strings.Join(first.NotVulnerable, " ") != "1.17.3+ 1.16.1+" {
		t.Errorf("unexpected first advisory: %+v", first)
	}
	if second.ID != "CVE-2026-137663" || second.Title != "Use-after-free when discarding request body" || second.Severity != "" ||
		second.Advisory != "https://my.f5.com/manage/s/article/K1" || strings.Join(second.Vulnerable, " ") != "0.8.21-1.31.10" {
		t.Errorf("unexpected second advisory: %+v", second)
	}
}

func TestParseRefusesAPageWithoutAdvisories(t *testing.T) {
	if _, err := parse("<html><body>moved</body></html>"); err == nil {
		t.Error("expected an error")
	}
}

func TestParseRefusesWhatItDoesNotRecognise(t *testing.T) {
	entry := func(lines ...string) string {
		return "<li><p>" + strings.Join(lines, "<br>") + "</p></li>"
	}
	link := `<a href="https://www.cve.org/CVERecord?id=CVE-2026-1">CVE-2026-1</a>`
	valid := entry("Other bug", `<a href="https://www.cve.org/CVERecord?id=CVE-2026-9">CVE-2026-9</a>`, "Not vulnerable: 1.31.11+", "Vulnerable: 1.25.0-1.31.10")
	cases := map[string]struct{ page, want string }{
		"open ended range":       {entry("Bug", link, "Not vulnerable: 1.31.11+", "Vulnerable: 1.25.0-1.31.x"), "unrecognised vulnerable item"},
		"fixed without a plus":   {entry("Bug", link, "Not vulnerable: 1.30.9 and later", "Vulnerable: 1.25.0-1.30.8"), "unrecognised not vulnerable item"},
		"renamed label":          {entry("Bug", link, "Fixed in: 1.31.11+", "Vulnerable: 1.25.0-1.31.10"), "unrecognised line"},
		"two CVEs":               {entry("Bug", link+` <a href="https://www.cve.org/CVERecord?id=CVE-2026-2">CVE-2026-2</a>`, "Vulnerable: 1.25.0-1.31.10"), "more than one CVE"},
		"unknown link":           {entry("Bug", link, `<a href="https://example.com/">Details</a>`, "Vulnerable: 1.25.0-1.31.10"), "unrecognised link"},
		"control character":      {entry("Bug&#27;[31m", link, "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"script advisory":        {entry("Bug", `<a href="javascript:alert(1)">Advisory</a>`, link, "Vulnerable: 1.25.0-1.31.10"), "not https"},
		"unknown severity":       {entry("Bug", link, "Severity: critical", "Vulnerable: 1.25.0-1.31.10"), "unknown severity"},
		"advisory with no CVE":   {entry("Bug", "Vulnerable: 1.25.0-1.31.10"), "no CVE"},
		"no vulnerable line":     {entry("Bug", link, "Not vulnerable: 1.31.11+"), "no Vulnerable line"},
		"every release fixed":    {entry("Bug", link, "Not vulnerable: 1.31.11+", "Vulnerable: all"), "affecting every release, with fixed releases"},
		"every release and more": {entry("Bug", link, "Vulnerable: all, 1.25.0"), "affecting every release and also"},
		"bidi override":          {entry("Bug\u202e", link, "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"zero width space":       {entry("Bug\u200b", link, "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"line separator":         {entry("Bug\u2028x", link, "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"paragraph separator":    {entry("Bug&#x2029;x", link, "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"format in a valid line": {entry("Bug", link, "Severity: low", "Not vulnerable: 1.31.11&#x2060;+", "Vulnerable: 1.25.0-1.31.10"), "control characters"},
		"empty title":            {entry("", link, "Not vulnerable: 1.31.11+", "Vulnerable: 1.25.0-1.31.10"), "no title"},
		"tag-only title":         {entry("<b> </b>", link, "Not vulnerable: 1.31.11+", "Vulnerable: 1.25.0-1.31.10"), "no title"},
		"unparseable release":    {entry("Bug", link, "Vulnerable: 1.25.0-1.99999999999999999999.0"), "1.99999999999999999999.0"},
	}
	for name, c := range cases {
		_, err := parse(c.page + valid)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got error %v, want one that mentions %q", name, err, c.want)
		}
	}
}

func TestParseCollapsesWhitespace(t *testing.T) {
	cves, err := parse("<li><p>Buffer\n   overflow\tin x<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-1\">CVE-2026-1</a><br>Vulnerable: 1.25.0</p></li>")
	if err != nil {
		t.Fatal(err)
	}
	if cves[0].Title != "Buffer overflow in x" {
		t.Errorf("title %q", cves[0].Title)
	}
}

func TestRunRefusesFewerAdvisories(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cves.json")
	if err := run(strings.NewReader(page), io.Discard, out, false); err != nil {
		t.Fatal(err)
	}
	one := "<li><p>Bug<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-1\">CVE-2026-1</a><br>Vulnerable: 1.25.0</p></li>"
	err := run(strings.NewReader(one), io.Discard, out, false)
	if err == nil || !strings.Contains(err.Error(), "-allow-fewer") || !strings.Contains(err.Error(), "Removed CVE-2019-9511") {
		t.Errorf("expected an error naming -allow-fewer and the removed advisories for a table with fewer advisories, got %v", err)
	}
	if err := run(strings.NewReader(one), io.Discard, out, true); err != nil {
		t.Errorf("-allow-fewer: %v", err)
	}
}

func TestRunPrintsTheChanges(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cves.json")
	first := "<li><p>Bug<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-1\">CVE-2026-1</a><br>Vulnerable: 1.25.0</p></li>" +
		"<li><p>Leak<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-2\">CVE-2026-2</a><br>Vulnerable: 1.25.0</p></li>"
	printed := &strings.Builder{}
	if err := run(strings.NewReader(first), printed, out, false); err != nil {
		t.Fatal(err)
	}
	if want := "Added CVE-2026-1 (`Bug`).\nAdded CVE-2026-2 (`Leak`).\n"; printed.String() != want {
		t.Errorf("first run printed %q, want %q", printed.String(), want)
	}
	second := "<li><p>Bug<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-1\">CVE-2026-1</a><br>Vulnerable: 1.25.0-1.25.1</p></li>" +
		"<li><p>Crash<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-3\">CVE-2026-3</a><br>Vulnerable: 1.25.0</p></li>"
	printed.Reset()
	if err := run(strings.NewReader(second), printed, out, false); err != nil {
		t.Fatal(err)
	}
	if want := "Changed CVE-2026-1 (`Bug`).\nRemoved CVE-2026-2 (`Leak`).\nAdded CVE-2026-3 (`Crash`).\n"; printed.String() != want {
		t.Errorf("second run printed %q, want %q", printed.String(), want)
	}
}

func TestCodeSpan(t *testing.T) {
	for text, want := range map[string]string{
		"Bug":                            "`Bug`",
		"![x](https://example.com/x)":    "`![x](https://example.com/x)`",
		"<img src=x> @someone Closes #1": "`<img src=x> @someone Closes #1`",
		"a `b` c":                        "``a `b` c``",
		"a ``b`` c":                      "```a ``b`` c```",
		"`b`":                            "`` `b` ``",
	} {
		if got := codeSpan(text); got != want {
			t.Errorf("codeSpan(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestRunEscapesTitles(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cves.json")
	page := "<li><p>Bug &lt;img src=x&gt; `x`<br><a href=\"https://www.cve.org/CVERecord?id=CVE-2026-1\">CVE-2026-1</a><br>Vulnerable: 1.25.0</p></li>"
	printed := &strings.Builder{}
	if err := run(strings.NewReader(page), printed, out, false); err != nil {
		t.Fatal(err)
	}
	if want := "Added CVE-2026-1 (`` Bug <img src=x> `x` ``).\n"; printed.String() != want {
		t.Errorf("printed %q, want %q", printed.String(), want)
	}
}
