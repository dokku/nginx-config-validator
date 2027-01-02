// Package report writes check results as text, JSON, SARIF 2.1.0 or GitHub Actions workflow commands.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/dokku/nginx-config-validator/internal/textescape"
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

	// BaseDir, when set, makes SARIF locations of files under it relative to it, with the %SRCROOT% base id, which
	// is what code scanning services such as GitHub's expect for files in a repository
	BaseDir string
}

// Write writes a report in a format
func Write(w io.Writer, format string, r *validator.Report, opts Options) error {
	switch format {
	case "", "text":
		return writeText(w, r, opts.Quiet)
	case "json":
		return writeJSON(w, r)
	case "sarif":
		return writeSARIF(w, r, opts)
	case "github":
		return writeGitHub(w, r)
	}
	return fmt.Errorf("unknown format %s, expected one of %s", textescape.Quote(format), strings.Join(Formats, ", "))
}

// writeText writes one line per finding, then a summary unless quiet
func writeText(w io.Writer, r *validator.Report, quiet bool) error {
	for _, f := range r.Findings {
		if _, err := fmt.Fprintf(w, "%s:%d: %s: %s [%s, risk %s]\n", escapeText(f.File), f.Line, escapeText(string(f.Action)), escapeMessage(f.Message, ""), escapeText(f.RuleID), escapeText(string(f.Risk))); err != nil {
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

// escapeText escapes the characters textescape.Hidden reports, so a value from a config or policy cannot start a new line of text
// output, reorder it, hide part of it or send terminal escape sequences
func escapeText(s string) string {
	return escapeHidden(s, "")
}

// escapeHidden escapes the characters textescape.Hidden reports, and backslashes, except those in keep
func escapeHidden(s string, keep string) string {
	return textescape.Escape(s, textescape.Hidden, keep)
}

// escapeMessage escapes the characters textescape.Hidden reports in a finding message, except those in keep. The
// message's backslashes were escaped when the finding was made, so they are left as they are
func escapeMessage(s string, keep string) string {
	return textescape.Again(s, textescape.Hidden, keep)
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
		message := escapeGitHubData(escapeMessage(f.Message, "\r\n") + " (" + escapeHidden(f.DocsURL, "\r\n") + ")")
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
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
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
	Tool               sarifTool                   `json:"tool"`
	OriginalURIBaseIDs map[string]sarifArtifactLoc `json:"originalUriBaseIds,omitempty"`
	Results            []sarifResult               `json:"results"`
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
	ID                   string             `json:"id"`
	ShortDescription     sarifText          `json:"shortDescription"`
	HelpURI              string             `json:"helpUri"`
	Help                 sarifText          `json:"help"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration"`
	Properties           map[string]any     `json:"properties"`
}

type sarifConfiguration struct {
	Enabled bool   `json:"enabled"`
	Level   string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex *int            `json:"ruleIndex,omitempty"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	Region           *sarifRegion     `json:"region,omitempty"`
}

type sarifArtifactLoc struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// sarifLevel returns the SARIF level for an action: error for refuse, warning for warn, none for off
func sarifLevel(action policy.Action) string {
	switch action {
	case policy.ActionRefuse:
		return "error"
	case policy.ActionWarn:
		return "warning"
	}
	return "none"
}

// securitySeverity returns the CVSS-like score code scanning services sort security results by, for a risk
func securitySeverity(risk policy.Risk) string {
	switch risk {
	case policy.RiskCritical:
		return "9.5"
	case policy.RiskHigh:
		return "8.0"
	case policy.RiskMedium:
		return "5.5"
	}
	return "2.0"
}

// fileURI returns a file URI for an absolute path, escaping what a URI cannot hold
func fileURI(path string) string {
	return (&url.URL{Scheme: "file", Path: path}).String()
}

// relativeURI returns a relative URI for a path under a base directory, or false when it is not under it
func relativeURI(base string, path string) (string, bool) {
	if base == "" {
		return "", false
	}
	prefix := strings.TrimSuffix(base, "/") + "/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	return (&url.URL{Path: strings.TrimPrefix(path, prefix)}).String(), true
}

// writeSARIF writes the report as a SARIF 2.1.0 log
func writeSARIF(w io.Writer, r *validator.Report, opts Options) error {
	driver := sarifDriver{
		Name:           "nginx-config-validator",
		Version:        opts.Version,
		InformationURI: "https://github.com/dokku/nginx-config-validator",
		Rules:          []sarifRule{},
	}
	index := map[string]int{}
	for _, rule := range opts.Catalog {
		meta := rule.Meta()
		tags := []string{"security"}
		if meta.CWE != "" {
			tags = append(tags, "external/cwe/"+strings.ToLower(meta.CWE))
		}
		properties := map[string]any{
			"risk":              string(meta.Risk),
			"security-severity": securitySeverity(meta.Risk),
			"tags":              tags,
		}
		if meta.CWE != "" {
			properties["cwe"] = meta.CWE
		}
		level := sarifLevel(meta.DefaultAction)
		index[meta.ID] = len(driver.Rules)
		driver.Rules = append(driver.Rules, sarifRule{
			ID:                   meta.ID,
			ShortDescription:     sarifText{meta.Summary},
			HelpURI:              meta.DocsURL(),
			Help:                 sarifText{fmt.Sprintf("%s. See %s", meta.Summary, meta.DocsURL())},
			DefaultConfiguration: sarifConfiguration{Enabled: level != "none", Level: level},
			Properties:           properties,
		})
	}
	driver.Rules = append(driver.Rules, sarifRule{
		ID:               validator.FindingLimitID,
		ShortDescription: sarifText{"The check found more findings than its limit and left the rest out"},
		HelpURI:          validator.FindingLimitDocs,
		Properties:       map[string]any{"risk": string(policy.RiskHigh), "security-severity": securitySeverity(policy.RiskHigh), "tags": []string{"security"}},
	})

	run := sarifRun{Tool: sarifTool{Driver: driver}, Results: []sarifResult{}}
	for _, f := range r.Findings {
		artifact := sarifArtifactLoc{URI: fileURI(f.File)}
		if uri, ok := relativeURI(opts.BaseDir, f.File); ok {
			artifact = sarifArtifactLoc{URI: uri, URIBaseID: "%SRCROOT%"}
			run.OriginalURIBaseIDs = map[string]sarifArtifactLoc{"%SRCROOT%": {URI: fileURI(strings.TrimSuffix(opts.BaseDir, "/") + "/")}}
		}
		location := sarifPhysicalLocation{ArtifactLocation: artifact}
		if f.Line > 0 {
			location.Region = &sarifRegion{StartLine: f.Line}
		}
		result := sarifResult{RuleID: f.RuleID, Level: sarifLevel(f.Action), Message: sarifText{f.Message}, Locations: []sarifLocation{{location}}}
		if i, ok := index[f.RuleID]; ok {
			result.RuleIndex = &i
		}
		run.Results = append(run.Results, result)
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}
