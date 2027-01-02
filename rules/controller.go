package rules

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/directives"
	"github.com/dokku/nginx-config-validator/policy"
)

func init() {
	register(
		locationPathCharset,
		controlCharacterInValue,
		valueBlocklist,
		fragmentContext,
		unknownDirective,
		moduleNotAllowed,
	)
}

// locationPathPattern is the charset prefix and exact locations must keep to, as ingress-nginx's validPathType
var locationPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)

var locationPathCharset = rule{
	meta: Meta{
		ID:            "location-path-charset",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionOff,
		Summary:       "Prefix and exact location paths use only letters, digits, ., _, - and /, starting with /",
		CWE:           "CWE-20",
		Subscribes:    []string{"location"},
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, arg := range Args(c, n) {
			if arg.Kind == directives.KindLocationPrefix && !locationPathPattern.MatchString(arg.Value) {
				c.Report(n, "location %s may only use letters, digits, ., _, - and / and must start with /; set rules.location-path-charset.action to off to allow it", quoteValue(arg.Value))
			}
		}
	},
}

var controlCharacterInValue = rule{
	meta: Meta{
		ID:            "control-character-in-value",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionOff,
		Summary:       "Directive names and parameters that hold a carriage return or line feed",
		CWE:           "CWE-93",
	},
	statement: func(c *Context, n *Node) {
		if n.CaptureContextOnly {
			return
		}
		for i, token := range n.Tokens {
			if strings.ContainsAny(token.Value, "\r\n") {
				what := "parameter"
				if i == 0 {
					what = "name"
				}
				c.Report(n, "%s %s %s holds a carriage return or line feed; set rules.control-character-in-value.action to off to allow it", n.Name(), what, quoteValue(token.Value))
				return
			}
		}
	},
}

var valueBlocklist = rule{
	meta: Meta{
		ID:            "value-blocklist",
		Risk:          policy.RiskLow,
		DefaultAction: policy.ActionOff,
		Summary:       "Parameters that contain a word from the policy's list, compared without case. Not a security boundary",
		Options: []Option{{Name: "words", Kind: "list",
			Summary: "the words to refuse; a parameter that contains one, as written or after nginx removes quotes and escapes, is reported"}},
	},
	statement: func(c *Context, n *Node) {
		if n.CaptureContextOnly {
			return
		}
		words := blocklistWords(c)
		tokens := n.Tokens[1:]
		if n.InValueBlock {
			tokens = n.Tokens
		}
		for _, token := range tokens {
			raw, value := toLower(token.Raw), toLower(token.Value)
			for _, word := range words {
				if strings.Contains(raw, word.lower) || strings.Contains(value, word.lower) {
					c.Report(n, "%s parameter %s contains %q from rules.value-blocklist.words", n.Name(), quoteValue(token.Value), word.written)
					return
				}
			}
		}
	},
}

// toLower lowercases text for value-blocklist; tests count its calls
var toLower = strings.ToLower

// blockedWord is a word of value-blocklist as written and lowercased
type blockedWord struct {
	written string
	lower   string
}

// blocklistWords returns the policy's words for value-blocklist, lowercased once per check
func blocklistWords(c *Context) []blockedWord {
	if words, ok := c.Data["value-blocklist.words"].([]blockedWord); ok {
		return words
	}
	words := []blockedWord{}
	for _, word := range c.ListOption("words") {
		if word != "" {
			words = append(words, blockedWord{written: word, lower: toLower(word)})
		}
	}
	c.Data["value-blocklist.words"] = words
	return words
}

var fragmentContext = rule{
	meta: Meta{
		ID:            "fragment-context",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Directives in a block the directive tables do not allow them in, including the declared parent block of a fragment",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		block, ok := BlockContext(c, n)
		if !ok {
			return
		}
		definitions := Definitions(c, n.Name())
		if len(definitions) == 0 {
			return
		}
		for _, d := range definitions {
			if allowedIn(d, block) {
				return
			}
		}
		c.Report(n, "the %s directive is not allowed in the %s block; set rules.fragment-context.action to off to allow it", n.Name(), block)
	},
}

var unknownDirective = rule{
	meta: Meta{
		ID:            "unknown-directive",
		Risk:          policy.RiskMedium,
		DefaultAction: policy.ActionWarn,
		Summary:       "Directives that are in no directive table for the policy's nginx versions and modules",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		if _, ok := BlockContext(c, n); !ok {
			return
		}
		if len(Definitions(c, n.Name())) > 0 {
			return
		}
		distro := c.Policy.Nginx.Distro != ""
		if limits := c.Policy.Limits; limits != nil && limits.ZonesTotal != "" {
			advice := "add its module to nginx.modules or widen nginx.min and nginx.max"
			if distro {
				advice = "set nginx.distro to a release whose nginx has it, or remove nginx.distro and set nginx.modules, nginx.min and nginx.max instead"
			}
			c.Report(n, "the %s directive is not in the directive tables for %s, so zone-size cannot count any shared memory it declares against limits.zones_total; %s to allow it", n.Name(), versionRange(c), advice)
			return
		}
		if distro {
			c.Report(n, "the %s directive is not in the directive tables for %s; set nginx.distro to a release whose nginx has it, remove nginx.distro and set nginx.modules, nginx.min and nginx.max instead, or set rules.unknown-directive.action to off to allow it", n.Name(), versionRange(c))
			return
		}
		c.Report(n, "the %s directive is not in the directive tables for %s; add its module to nginx.modules, widen nginx.min and nginx.max, or set rules.unknown-directive.action to off to allow it", n.Name(), versionRange(c))
	},
}

// versionRange describes the policy's nginx versions and modules for messages, worked out once per check
func versionRange(c *Context) string {
	if text, ok := c.Data["version-range"].(string); ok {
		return text
	}
	text := describeVersionRange(c)
	c.Data["version-range"] = text
	return text
}

// describeVersionRange describes the policy's nginx versions and modules
func describeVersionRange(c *Context) string {
	countVisit("version-range")
	p := c.Policy
	versions := checkVersions(c)
	text := "nginx " + versions[0]
	if len(versions) > 1 {
		text += " to " + versions[len(versions)-1]
	}
	if p.Nginx.Distro != "" {
		if _, ok := c.Tables().Distro(p.Nginx.Distro); ok {
			return text + " as nginx.distro " + p.Nginx.Distro + " packages it"
		}
		return text + ", since the directive tables do not list nginx.distro " + p.Nginx.Distro
	}
	if len(p.Nginx.Modules) > 0 {
		text += " with the modules " + strings.Join(p.Nginx.Modules, ", ")
	}
	return text
}

var moduleNotAllowed = rule{
	meta: Meta{
		ID:            "module-not-allowed",
		Risk:          policy.RiskHigh,
		DefaultAction: policy.ActionRefuse,
		Summary:       "Directives from modules in deny.modules, and directives in deny.directives",
	},
	statement: func(c *Context, n *Node) {
		if !Checked(n) {
			return
		}
		for _, name := range c.Policy.Deny.Directives {
			if n.Name() == name {
				c.Report(n, "the %s directive is listed in deny.directives", n.Name())
				return
			}
		}
		if len(c.Policy.Deny.Modules) == 0 {
			return
		}
		definitions := directives.Lookup(n.Name())
		if block, ok := BlockContext(c, n); ok {
			inBlock := []directives.Definition{}
			for _, d := range definitions {
				if allowedIn(d, block) {
					inBlock = append(inBlock, d)
				}
			}
			if len(inBlock) > 0 {
				definitions = inBlock
			}
		}
		for _, d := range definitions {
			if listsModule(c.Policy.Deny.Modules, d.Module) {
				c.Report(n, "the %s directive comes from the %s module, which deny.modules refuses", n.Name(), d.Module)
				return
			}
		}
	},
}

// quoteValue returns a value for a message, quoted when it holds spaces, quotes or control characters
func quoteValue(value string) string {
	if value == "" || strings.ContainsAny(value, " \t\r\n\"'\\;{}") {
		return strconv.Quote(value)
	}
	return value
}
