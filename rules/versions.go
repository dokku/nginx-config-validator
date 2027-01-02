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
	register(VersionRules(nil)...)
}

// VersionRules returns the version-aware rules reading the given data tables; nil reads the check's tables, which
// are the bundled ones unless a caller set others with SetTables
func VersionRules(tables *data.Tables) []Rule {
	return []Rule{
		deprecatedDirective{tables: tables},
		moduleUnavailable{tables: tables},
		nginxVersionCVE{tables: tables},
	}
}

// SetTables makes the check use other data tables than the bundled ones, for the version-aware rules and for the
// nginx.min a distro sets
func (c *Context) SetTables(tables *data.Tables) {
	c.Data["tables"] = tables
}

// Tables returns the data tables of the check: the ones set with SetTables, or the bundled ones
func (c *Context) Tables() *data.Tables {
	if tables, ok := c.Data["tables"].(*data.Tables); ok && tables != nil {
		return tables
	}
	return data.Bundled()
}

// NginxRange returns the oldest and newest nginx releases a policy covers. nginx.distro sets both from the distro
// table. Otherwise an unset nginx.min is the oldest release in the directive tables, and an unset or latest nginx.max
// is the newest, or nginx.min when that is newer, since the tables lag nginx releases.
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
		if compare(minimum, maximum) > 0 {
			maximum = minimum
		}
	}
	return minimum, maximum
}

// versionState is what the version-aware rules work out once per check
type versionState struct {
	tables  *data.Tables
	enabled bool
	minimum string
	maximum string
	note    string

	// removed caches removedIn per directive name, "" for a directive that was not removed
	removed map[string]string
}

// versionsFor returns the check's version state for a rule's tables, computing it on first use
func versionsFor(c *Context, tables *data.Tables) *versionState {
	if tables == nil {
		tables = c.Tables()
	}
	states, ok := c.Data["versions"].(map[*data.Tables]*versionState)
	if !ok {
		states = map[*data.Tables]*versionState{}
		c.Data["versions"] = states
	}
	if s, ok := states[tables]; ok {
		return s
	}
	minimum, maximum := NginxRange(c.Policy, tables)
	s := &versionState{
		tables:  tables,
		enabled: nginxSet(c.Policy),
		minimum: minimum,
		maximum: maximum,
		note:    versionNote(c.Policy, maximum),
		removed: map[string]string{},
	}
	states[tables] = s
	return s
}

// removedIn returns the release a directive was removed in at or below nginx.max, cached per name
func (s *versionState) removedIn(name string) (string, bool) {
	removed, ok := s.removed[name]
	if !ok {
		removed, _ = removedIn(name, s.maximum)
		s.removed[name] = removed
	}
	return removed, removed != ""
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
	if !Checked(n) {
		return
	}
	s := versionsFor(c, r.tables)
	if !s.enabled {
		return
	}

	if removed, ok := s.removedIn(n.Name()); ok {
		c.Report(n, "the %s directive was removed in nginx %s, and %s", n.Name(), removed, s.note)
		return
	}

	for _, d := range s.tables.Deprecations {
		if d.Directive != n.Name() || compare(d.DeprecatedSince, s.maximum) > 0 {
			continue
		}
		subject := fmt.Sprintf("the %s directive", n.Name())
		if d.Parameter != "" {
			value, ok := parameterArg(n.Args(), d.Parameter)
			if !ok {
				continue
			}
			subject = fmt.Sprintf("the %s parameter of the %s directive (%s)", d.Parameter, n.Name(), quoted(value))
		}
		instead := ""
		if d.Replacement != "" {
			instead = "; use " + d.Replacement + " instead"
		}
		if d.RemovedSince != "" && compare(d.RemovedSince, s.maximum) <= 0 {
			c.Report(n, "%s was removed in nginx %s, and %s%s", subject, d.RemovedSince, s.note, instead)
			continue
		}
		c.Report(n, "%s is deprecated since nginx %s, and %s%s", subject, d.DeprecatedSince, s.note, instead)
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
	distro, ok := versionsFor(c, r.tables).tables.Distro(c.Policy.Nginx.Distro)
	if !ok {
		return
	}
	definitions := directives.Lookup(n.Name())
	if len(definitions) == 0 {
		return
	}

	family := blockFamily(c.insideBlock(n.enclosingBlock()).outer)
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

// blockFamily returns which part of nginx a block path is in, from the name of its outermost block: main, http, stream
// or mail
func blockFamily(outer string) string {
	switch outer {
	case "http", "stream", "mail":
		return outer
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
	s := versionsFor(c, r.tables)
	if c.Policy.Nginx.Distro != "" || !s.enabled {
		return
	}
	releases := releasesBetween(s.minimum, s.maximum)
	for _, cve := range s.tables.CVEs {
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
		c.Report(nil, "%s (%s%s) affects nginx %s, which is between nginx.min %s and nginx.max %s; %s", cve.ID, cve.Title, severity, affected, s.minimum, s.maximum, cveAdvice(cve, affected, s.minimum, s.maximum, c.Policy.Nginx.Max != "" && c.Policy.Nginx.Max != "latest"))
	}
}

// cveAdvice says which policy change removes a CVE finding. When nginx.min is affected, it names the fixed release on
// nginx.min's branch, or the newest fixed release when that branch has none, and says to raise nginx.max too when that
// release is above an explicit nginx.max. When nginx.max is unset or latest, maximum follows a newer nginx.min, so
// raising nginx.min is enough. When nginx.min is not affected, the finding comes from a later release, so it
// suggests lowering nginx.max below that release.
func cveAdvice(cve data.CVE, affected string, minimum string, maximum string, maxSet bool) string {
	if affected != minimum {
		return fmt.Sprintf("nginx.min %s is not affected, so lower nginx.max below %s", minimum, affected)
	}
	branch, newest := "", ""
	for _, entry := range cve.NotVulnerable {
		fixed := strings.TrimSuffix(entry, "+")
		if newest == "" || compare(fixed, newest) > 0 {
			newest = fixed
		}
		if sameBranch(fixed, affected) && compare(fixed, affected) > 0 {
			branch = fixed
		}
	}
	fixed, where := branch, "the fix for its branch is in"
	if fixed == "" {
		fixed, where = newest, "its branch has no fix, and it is fixed in"
	}
	switch {
	case fixed == "":
		return "nginx.org lists no fixed release"
	case compare(fixed, maximum) > 0 && maxSet:
		return fmt.Sprintf("%s %s, above nginx.max %s, so raise nginx.min and nginx.max to at least %s", where, fixed, maximum, fixed)
	case compare(fixed, maximum) > 0:
		return fmt.Sprintf("%s %s, so raise nginx.min to at least %s", where, fixed, fixed)
	}
	return fmt.Sprintf("%s %s, so raise nginx.min to %s", where, fixed, fixed)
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
