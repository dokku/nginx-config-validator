// Package report writes check results as text, JSON, SARIF 2.1.0 or GitHub Actions workflow commands.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

// Formats are the output formats Write accepts
var Formats = []string{"text", "json", "sarif", "github"}

// Options change how a report is written
type Options struct {
	// Catalog are the rules listed in SARIF output
	Catalog []rules.Rule

	// Version names the tool version in SARIF output
	Version string

	// Quiet leaves out the summary line of text output
	Quiet bool
}

// Write writes a report in a format
func Write(w io.Writer, format string, r *validator.Report, opts Options) error {
	switch format {
	case "", "text":
		return writeText(w, r, opts.Quiet)
	case "json":
		return writeJSON(w, r)
	case "sarif":
		return writeSARIF(w, r, opts.Catalog, opts.Version)
	case "github":
		return writeGitHub(w, r)
	}
	return fmt.Errorf("unknown format %q, expected one of %s", format, strings.Join(Formats, ", "))
}

// writeText writes one line per finding, then a summary unless quiet
func writeText(w io.Writer, r *validator.Report, quiet bool) error {
	for _, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "%s:%d: %s: %s [%s, risk %s]\n", escapeText(f.File), f.Line, escapeText(string(f.Action)), escapeText(f.Message), escapeText(f.RuleID), escapeText(string(f.Risk))); err != nil {
			return err
		}
	}
	if quiet {
		return nil
	}
	summary := "allowed"
	if !r.Allowed {
		summary = "refused"
	}
	if r.FindingsLeftOut > 0 {
		_, err := fmt.Fprintf(w, "%s (%d findings, %d more left out)\n", summary, len(r.Findings), r.FindingsLeftOut)
		return err
	}
	_, err := fmt.Fprintf(w, "%s (%d findings)\n", summary, len(r.Findings))
	return err
}

// escapeText escapes the characters hidden reports, so a value from a config or policy cannot start a new line of text
// output, reorder it, hide part of it or send terminal escape sequences
func escapeText(s string) string {
	return escapeHidden(s, "")
}

// escapeHidden escapes the characters hidden reports, except those in keep: a control character below U+00A0 as
// \xNN, and any other as \u{NNNN}
func escapeHidden(s string, keep string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case strings.ContainsRune(keep, r) || !hidden(r):
			b.WriteRune(r)
		case r < 0xa0:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
	}
	return b.String()
}

// hidden returns whether a character is escaped in output: C0 and C1 controls and DEL; U+2028 and U+2029; Bidi_Control
// characters; Default_Ignorable_Code_Point characters, such as U+00AD, U+034F, U+115F, U+1160, U+17B4, U+180E, U+200B,
// U+2060 to U+2064, U+3164, U+FFA0, U+FEFF and the tag characters U+E0000 to U+E007F; private use characters;
// noncharacters and unassigned code points; and U+2800 braille blank. U+200C, U+200D and the variation selectors
// U+FE00 to U+FE0F and U+E0100 to U+E01EF are not escaped, since real text needs them, and neither are letters,
// combining marks, emoji or spaces such as U+00A0 and U+3000. Unassigned means unassigned in the Unicode version of
// Go's unicode package.
func hidden(r rune) bool {
	switch {
	case r == 0x200c || r == 0x200d || (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef):
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return true
	case r == 0x2028 || r == 0x2029 || r == 0x2800:
		return true
	case unicode.Is(unicode.Bidi_Control, r), defaultIgnorable(r), unicode.Is(unicode.Co, r):
		return true
	}
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
}

// defaultIgnorable returns whether a character has Unicode's derived Default_Ignorable_Code_Point property:
// Other_Default_Ignorable_Code_Point, format characters and variation selectors, less white space, U+FFF9 to U+FFFB,
// U+13430 to U+1343F and prepended concatenation marks
func defaultIgnorable(r rune) bool {
	if unicode.Is(unicode.White_Space, r) || (r >= 0xfff9 && r <= 0xfffb) || (r >= 0x13430 && r <= 0x1343f) || unicode.Is(unicode.Prepended_Concatenation_Mark, r) {
		return false
	}
	return unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r)
}

// writeJSON writes the report as JSON
func writeJSON(w io.Writer, r *validator.Report) error {
	findings := r.Findings
	if findings == nil {
		findings = []validator.Finding{}
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(validator.Report{Allowed: r.Allowed, Findings: findings, FindingsLeftOut: r.FindingsLeftOut})
}

// writeGitHub writes one workflow command per finding: error for refuse, warning for warn
func writeGitHub(w io.Writer, r *validator.Report) error {
	for _, f := range r.Findings {
		level := "warning"
		if f.Action == policy.ActionRefuse {
			level = "error"
		}
		message := escapeGitHubData(fmt.Sprintf("%s (%s)", f.Message, f.DocsURL))
		line := ""
		if f.Line > 0 {
			line = fmt.Sprintf(",line=%d", f.Line)
		}
		if _, err := fmt.Fprintf(w, "::%s file=%s%s,title=%s::%s\n", level, escapeGitHubProperty(f.File), line, escapeGitHubProperty(f.RuleID), message); err != nil {
			return err
		}
	}
	return nil
}

// escapeGitHubData escapes a workflow command message
func escapeGitHubData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(escapeHidden(s, "\r\n"))
}

// escapeGitHubProperty escapes a workflow command property value
func escapeGitHubProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(escapeHidden(s, "\r\n"))
}

// sarif* are the parts of a SARIF 2.1.0 log this tool writes
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	HelpURI          string            `json:"helpUri"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// writeSARIF writes the report as a SARIF 2.1.0 log
func writeSARIF(w io.Writer, r *validator.Report, catalog []rules.Rule, version string) error {
	driver := sarifDriver{
		Name:           "nginx-config-validator",
		Version:        version,
		InformationURI: "https://github.com/dokku/nginx-config-validator",
		Rules:          []sarifRule{},
	}
	for _, rule := range catalog {
		meta := rule.Meta()
		properties := map[string]string{"risk": string(meta.Risk)}
		if meta.CWE != "" {
			properties["cwe"] = meta.CWE
		}
		driver.Rules = append(driver.Rules, sarifRule{ID: meta.ID, ShortDescription: sarifText{meta.Summary}, HelpURI: meta.DocsURL(), Properties: properties})
	}
	driver.Rules = append(driver.Rules, sarifRule{
		ID:               validator.FindingLimitID,
		ShortDescription: sarifText{"The check found more findings than its limit and left the rest out"},
		HelpURI:          validator.FindingLimitDocs,
		Properties:       map[string]string{"risk": string(policy.RiskHigh)},
	})

	results := []sarifResult{}
	for _, f := range r.Findings {
		level := "warning"
		if f.Action == policy.ActionRefuse {
			level = "error"
		}
		location := sarifPhysicalLocation{ArtifactLocation: sarifArtifact{URI: "file://" + f.File}}
		if f.Line > 0 {
			location.Region = &sarifRegion{StartLine: f.Line}
		}
		results = append(results, sarifResult{RuleID: f.RuleID, Level: level, Message: sarifText{f.Message}, Locations: []sarifLocation{{location}}})
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	})
}
