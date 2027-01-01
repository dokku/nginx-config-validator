package commands

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/dokku/nginx-config-validator/docs"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// ExplainCommand prints what a rule checks, its options and examples
type ExplainCommand struct {
	command.Meta
}

// Name returns the command name
func (c *ExplainCommand) Name() string {
	return "explain"
}

// Synopsis returns a one-line description
func (c *ExplainCommand) Synopsis() string {
	return "Prints what a rule checks, its options and examples"
}

// Help returns the command help
func (c *ExplainCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *ExplainCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Explain the serve-path rule",
			Command:     fmt.Sprintf("%s %s serve-path", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *ExplainCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "rule-id",
			Description: "the ID of a built-in rule, as listed by the rules command",
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *ExplainCommand) AutocompleteArgs() complete.Predictor {
	ids := []string{}
	for _, rule := range rules.Catalog() {
		ids = append(ids, rule.Meta().ID)
	}
	return complete.PredictSet(ids...)
}

// FlagSet returns the command flags
func (c *ExplainCommand) FlagSet() *flag.FlagSet {
	return c.Meta.FlagSet(c.Name(), command.FlagSetClient)
}

// AutocompleteFlags completes the flags
func (c *ExplainCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(command.FlagSetClient)
}

// Run runs the command
func (c *ExplainCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["rule-id"].StringValue()
		rule, ok := rules.Find(id)
		if !ok {
			return command.NewUsageError("unknown rule %q, run the rules command to list them", id)
		}
		page, err := fs.ReadFile(docs.Rules, "rules/"+id+".md")
		if err != nil {
			return fmt.Errorf("the rule %s has no docs page: %w", id, err)
		}
		c.Ui.Output(strings.TrimRight(renderExplain(rule.Meta(), string(page)), "\n"))
		return nil
	})
}

// renderExplain returns a rule's summary, risk, default action, options, examples from its docs page, and its action
// and option keys in the policy
func renderExplain(meta rules.Meta, page string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s\n\n", meta.ID, meta.Summary)
	fmt.Fprintf(&b, "Risk: %s\n", meta.Risk)
	fmt.Fprintf(&b, "Default action: %s\n", meta.DefaultAction)
	if meta.CWE != "" {
		fmt.Fprintf(&b, "CWE: %s\n", meta.CWE)
	}
	fmt.Fprintf(&b, "Docs: %s\n", meta.DocsURL())

	if len(meta.Options) > 0 {
		b.WriteString("\nOptions:\n")
		for _, option := range meta.Options {
			values := option.Kind
			if len(option.Values) > 0 {
				values = strings.Join(option.Values, ", ")
			}
			if option.Default != "" {
				values += "; default " + option.Default
			}
			fmt.Fprintf(&b, "  %s (%s): %s\n", option.Name, values, option.Summary)
		}
	}

	if examples := docsExamples(page); examples != "" {
		fmt.Fprintf(&b, "\nExamples:\n%s", examples)
	}

	b.WriteString("\nPolicy:\n")
	fmt.Fprintf(&b, "  rules.%s.action: refuse, warn or off\n", meta.ID)
	for _, option := range meta.Options {
		fmt.Fprintf(&b, "  rules.%s.%s\n", meta.ID, option.Name)
	}
	return b.String()
}

// docsExamples returns the "## Examples" section of a docs page as indented text, without its code fences or the
// backticks of its labels
func docsExamples(page string) string {
	var b strings.Builder
	inSection, inCode := false, false
	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(line, "## ") {
			inSection = line == "## Examples"
			continue
		}
		if !inSection {
			continue
		}
		switch {
		case strings.HasPrefix(line, "```"):
			inCode = !inCode
		case inCode:
			fmt.Fprintf(&b, "    %s\n", line)
		case strings.TrimSpace(line) != "":
			fmt.Fprintf(&b, "  %s\n", strings.ReplaceAll(line, "`", ""))
		}
	}
	return b.String()
}
