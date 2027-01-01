package main

import (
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
