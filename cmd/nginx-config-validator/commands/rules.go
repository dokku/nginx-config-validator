package commands

import (
	"fmt"
	"strings"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// RulesCommand lists the built-in rules
type RulesCommand struct {
	command.Meta

	format string
}

// ruleFormats are the formats the rules command accepts
var ruleFormats = []string{"text", "json"}

// ruleEntry is a rule as the rules command prints it
type ruleEntry struct {
	ID            string         `json:"id"`
	Risk          string         `json:"risk"`
	DefaultAction string         `json:"default_action"`
	Summary       string         `json:"summary"`
	CWE           string         `json:"cwe,omitempty"`
	DocsURL       string         `json:"docs_url"`
	Options       []rules.Option `json:"options"`
}

// Name returns the command name
func (c *RulesCommand) Name() string {
	return "rules"
}

// Synopsis returns a one-line description
func (c *RulesCommand) Synopsis() string {
	return "Lists the built-in rules"
}

// Help returns the command help
func (c *RulesCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *RulesCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "List the rules with their options as JSON",
			Command:     fmt.Sprintf("%s %s --format json", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *RulesCommand) Arguments() []command.Argument {
	return []command.Argument{}
}

// AutocompleteArgs completes the positional arguments
func (c *RulesCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

// FlagSet returns the command flags
func (c *RulesCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.format, "format", "text", "the output format: text, json")
	return f
}

// AutocompleteFlags completes the flags
func (c *RulesCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--format": complete.PredictSet(ruleFormats...)},
	)
}

// Run runs the command
func (c *RulesCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.run()
	})
}

func (c *RulesCommand) run() error {
	if !validFormat(c.format, ruleFormats) {
		return command.NewUsageError("unknown format %q, expected one of %s", c.format, strings.Join(ruleFormats, ", "))
	}

	entries := []ruleEntry{}
	for _, rule := range rules.Catalog() {
		meta := rule.Meta()
		options := meta.Options
		if options == nil {
			options = []rules.Option{}
		}
		entries = append(entries, ruleEntry{
			ID:            meta.ID,
			Risk:          string(meta.Risk),
			DefaultAction: string(meta.DefaultAction),
			Summary:       meta.Summary,
			CWE:           meta.CWE,
			DocsURL:       meta.DocsURL(),
			Options:       options,
		})
	}

	if c.format == "json" {
		return c.OutputJSON(entries)
	}

	rows := [][]string{}
	for _, entry := range entries {
		rows = append(rows, []string{entry.ID, entry.Risk, entry.DefaultAction, entry.Summary})
	}
	return c.OutputTable([]string{"RULE", "RISK", "DEFAULT", "SUMMARY"}, rows)
}
