package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dokku/nginx-config-validator/data"
	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(VersionRules(data.Bundled())...)
}

// VersionRules returns the version-aware rules reading the given data tables
func VersionRules(tables *data.Tables) []Rule {
	return []Rule{
		deprecatedDirective{tables: tables},
		moduleUnavailable{tables: tables},
		nginxVersionCVE{tables: tables},
	}
}

// NginxRange returns the oldest and newest nginx releases a policy covers. nginx.distro sets both from the distro
// table. Otherwise an unset nginx.min is the oldest release in the directive tables, and an unset or latest nginx.max
// is the newest.
func NginxRange(p *policy.Policy, tables *data.Tables) (string, string) {
	if p.Nginx.Distro != "" {
		if d, ok := tables.Distro(p.Nginx.Distro); ok {
			return d.NginxMin, d.NginxMax
		}
	}
	minimum, maximum := p.Nginx.Min, p.Nginx.Max
	if minimum == "" {
		minimum = directives.NginxVersions()[0]
	}
	if maximum == "" || maximum == "latest" {
		maximum = directives.LatestVersion()
	}
	return minimum, maximum
}

// compare returns -1, 0 or 1 as release a is older than, the same as, or newer than b; a release that does not
// parse sorts first
func compare(a string, b string) int {
	x, errX := directives.ParseVersion(a)
	y, errY := directives.ParseVersion(b)
	switch {
	case errX != nil && errY != nil:
		return 0
	case errX != nil:
		return -1
	case errY != nil:
		return 1
	}
	return directives.CompareVersions(x, y)
}

// nginxSet returns whether the policy names the nginx releases at all; a policy without nginx.min, nginx.max or
// nginx.distro leaves the deprecation and CVE rules off, as a section left out turns its rules off
func nginxSet(p *policy.Policy) bool {
	return p.Nginx.Min != "" || p.Nginx.Max != "" || p.Nginx.Distro != ""
}

// versionNote names the policy setting a version-aware finding depends on
func versionNote(p *policy.Policy, maximum string) string {
	if p.Nginx.Distro != "" {
		return fmt.Sprintf("nginx.distro %s ships nginx %s", p.Nginx.Distro, maximum)
	}
	return fmt.Sprintf("nginx.max is %s", maximum)
}

// deprecatedDirective flags deprecated directives and parameters, and directives removed at or below nginx.max
type deprecatedDirective struct {
	tables *data.Tables
}

// Meta returns the rule's metadata
func (r deprecatedDirective) Meta() Meta {
	return Meta{
		ID:            "deprecated-directive",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "Directives and parameters nginx deprecated or removed at or below nginx.max",
	}
}

// Statement checks one statement against the deprecations and the directive tables
func (r deprecatedDirective) Statement(c *Context, n *Node) {
	if !Checked(n) || !nginxSet(c.Policy) {
		return
	}
	_, maximum := NginxRange(c.Policy, r.tables)
	note := versionNote(c.Policy, maximum)

	if removed, ok := removedIn(n.Name(), maximum); ok {
		c.Report(n, "the %s directive was removed in nginx %s, and %s", n.Name(), removed, note)
		return
	}

	for _, d := range r.tables.Deprecations {
		if d.Directive != n.Name() || compare(d.DeprecatedSince, maximum) > 0 {
			continue
		}
		subject := fmt.Sprintf("the %s directive", n.Name())
		if d.Parameter != "" {
			value, ok := parameterArg(n.Args(), d.Parameter)
			if !ok {
				continue
			}
			subject = fmt.Sprintf("the %s parameter of the %s directive (%s)", d.Parameter, n.Name(), value)
		}
		instead := ""
		if d.Replacement != "" {
			instead = "; use " + d.Replacement + " instead"
		}
		if d.RemovedSince != "" && compare(d.RemovedSince, maximum) <= 0 {
			c.Report(n, "%s was removed in nginx %s, and %s%s", subject, d.RemovedSince, note, instead)
			continue
		}
		c.Report(n, "%s is deprecated since nginx %s, and %s%s", subject, d.DeprecatedSince, note, instead)
	}
}

// Finish does nothing
func (r deprecatedDirective) Finish(c *Context) {}

// parameterArg returns the argument that is a parameter or starts with it followed by "="
func parameterArg(args []string, parameter string) (string, bool) {
	for _, arg := range args {
		if arg == parameter || strings.HasPrefix(arg, parameter+"=") {
			return arg, true
		}
	}
	return "", false
}

// removedIn returns the first release a directive is missing from, when the directive tables have it in some release
// at or below maximum but not in maximum itself
func removedIn(name string, maximum string) (string, bool) {
	definitions := directives.Lookup(name)
	if len(definitions) == 0 {
		return "", false
	}
	present := func(version string) bool {
		for _, d := range definitions {
			if d.InVersion(version) {
				return true
			}
		}
		return false
	}
	if present(maximum) {
		return "", false
	}
	versions := directives.NginxVersions()
	last := -1
	for i, version := range versions {
		if compare(version, maximum) > 0 {
			break
		}
		if present(version) {
			last = i
		}
	}
	if last < 0 || last+1 >= len(versions) || compare(versions[last+1], maximum) > 0 {
		return "", false
	}
	return versions[last+1], true
}

// moduleUnavailable flags directives from modules the declared distro does not package
type moduleUnavailable struct {
	tables *data.Tables
}

// Meta returns the rule's metadata
func (r moduleUnavailable) Meta() Meta {
	return Meta{
		ID:            "module-unavailable",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "Directives from modules the distro set in nginx.distro does not package",
	}
}

// Statement checks that some module the distro packages defines the directive for the block it is in
func (r moduleUnavailable) Statement(c *Context, n *Node) {
	if c.Policy.Nginx.Distro == "" || !Checked(n) {
		return
	}
	distro, ok := r.tables.Distro(c.Policy.Nginx.Distro)
	if !ok {
		return
	}
	definitions := directives.Lookup(n.Name())
	if len(definitions) == 0 {
		return
	}

	family := blockFamily(n.BlockPath(c.Config.Root))
	candidates := []directives.Definition{}
	for _, d := range definitions {
		if definitionFamilies(d)[family] {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		candidates = definitions
	}

	modules := []string{}
	seen := map[string]bool{}
	for _, d := range candidates {
		if distro.HasModule(d.Module) {
			return
		}
		if !seen[d.Module] {
			seen[d.Module] = true
			modules = append(modules, d.Module)
		}
	}
	sort.Strings(modules)
	c.Report(n, "the %s directive comes from the %s module, which the nginx packages of nginx.distro %s do not include", n.Name(), strings.Join(modules, " or "), distro.Name)
}

// Finish does nothing
func (r moduleUnavailable) Finish(c *Context) {}

// blockFamily returns which part of nginx a block path is in: main, http, stream or mail
func blockFamily(path []string) string {
	if len(path) == 0 {
		return "main"
	}
	switch path[0] {
	case "http", "stream", "mail":
		return path[0]
	}
	return "main"
}

// definitionFamilies returns the parts of nginx a definition may appear in
func definitionFamilies(d directives.Definition) map[string]bool {
	families := map[string]bool{}
	for _, block := range d.Blocks() {
		switch {
		case block == "main" || block == "events":
			families["main"] = true
		case block == "stream" || strings.HasPrefix(block, "stream."):
			families["stream"] = true
		case block == "mail" || strings.HasPrefix(block, "mail."):
			families["mail"] = true
		default:
			families["http"] = true
		}
	}
	return families
}

// nginxVersionCVE flags nginx security advisories that affect a release between nginx.min and nginx.max
type nginxVersionCVE struct {
	tables *data.Tables
}

// Meta returns the rule's metadata
func (r nginxVersionCVE) Meta() Meta {
	return Meta{
		ID:            "nginx-version-cve",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionWarn,
		Summary:       "nginx security advisories affecting a release between nginx.min and nginx.max",
	}
}

// Statement does nothing; the rule reports once per check
func (r nginxVersionCVE) Statement(c *Context, n *Node) {}

// Finish reports each advisory once, against the entry file. It is skipped for nginx.distro, since distro packages
// carry fixes without changing the version.
func (r nginxVersionCVE) Finish(c *Context) {
	if c.Policy.Nginx.Distro != "" || !nginxSet(c.Policy) {
		return
	}
	minimum, maximum := NginxRange(c.Policy, r.tables)
	releases := releasesBetween(minimum, maximum)
	for _, cve := range r.tables.CVEs {
		affected := ""
		for _, release := range releases {
			if Affected(cve, release) {
				affected = release
				break
			}
		}
		if affected == "" {
			continue
		}
		severity := ""
		if cve.Severity != "" {
			severity = ", severity " + cve.Severity
		}
		fixed := "no fixed release is listed"
		if len(cve.NotVulnerable) > 0 {
			fixed = "fixed in " + strings.Join(cve.NotVulnerable, ", ")
		}
		c.Report(nil, "%s (%s%s) affects nginx %s, which is between nginx.min %s and nginx.max %s; %s, so raise nginx.min past it", cve.ID, cve.Title, severity, affected, minimum, maximum, fixed)
	}
}

// releasesBetween returns the releases to test between two releases: both ends and every release in the directive
// tables between them, oldest first
func releasesBetween(minimum string, maximum string) []string {
	releases := []string{minimum}
	for _, version := range directives.NginxVersions() {
		if compare(version, minimum) > 0 && compare(version, maximum) < 0 {
			releases = append(releases, version)
		}
	}
	if compare(maximum, minimum) > 0 {
		releases = append(releases, maximum)
	}
	return releases
}

// Affected returns whether an advisory affects a release: the release is in a vulnerable range and not fixed. A
// fixed entry such as 1.30.9+ covers later releases of its branch, 1.30, and the newest fixed entry also covers every
// later release.
func Affected(cve data.CVE, release string) bool {
	in := false
	for _, r := range cve.Vulnerable {
		low, high, found := strings.Cut(r, "-")
		if !found {
			high = low
		}
		if compare(release, low) >= 0 && compare(release, high) <= 0 {
			in = true
			break
		}
	}
	if !in {
		return false
	}

	newest := ""
	for _, entry := range cve.NotVulnerable {
		fixed := strings.TrimSuffix(entry, "+")
		if newest == "" || compare(fixed, newest) > 0 {
			newest = fixed
		}
		if sameBranch(fixed, release) && compare(release, fixed) >= 0 {
			return false
		}
	}
	return newest == "" || compare(release, newest) < 0
}

// sameBranch returns whether two releases share their first two numbers, such as 1.30.9 and 1.30.2
func sameBranch(a string, b string) bool {
	x, errX := directives.ParseVersion(a)
	y, errY := directives.ParseVersion(b)
	if errX != nil || errY != nil || len(x) < 2 || len(y) < 2 {
		return false
	}
	return x[0] == y[0] && x[1] == y[1]
}
