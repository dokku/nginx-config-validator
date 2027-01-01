package commands

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// DumpCommand prints a config with its includes expanded in place
type DumpCommand struct {
	command.Meta

	confRoot string
}

// Name returns the command name
func (c *DumpCommand) Name() string {
	return "dump"
}

// Synopsis returns a one-line description
func (c *DumpCommand) Synopsis() string {
	return "Prints a config with its includes expanded in place"
}

// Help returns the command help
func (c *DumpCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *DumpCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Print a full config with its includes expanded",
			Command:     fmt.Sprintf("%s %s /etc/nginx/nginx.conf", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *DumpCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "file",
			Description: "the config or fragment to print",
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *DumpCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictFiles("*")
}

// FlagSet returns the command flags
func (c *DumpCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.confRoot, "conf-root", "", "the directory relative includes resolve against (default: the file's directory)")
	return f
}

// AutocompleteFlags completes the flags
func (c *DumpCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--conf-root": complete.PredictDirs("*")},
	)
}

// Run runs the command
func (c *DumpCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ctx := c.Meta.Context
		if ctx == nil {
			ctx = context.Background()
		}
		config, err := loadConfig(ctx, arguments["file"].StringValue(), c.confRoot, "")
		if err != nil {
			return err
		}
		if text := strings.TrimRight(renderDump(config), "\n"); text != "" {
			c.Ui.Output(text)
		}
		return nil
	})
}

// dumper writes statements as config text, with a "# file:line" comment before each run of statements from one file
type dumper struct {
	b    strings.Builder
	file string
}

// renderDump returns a loaded config as text with its includes expanded in place. Each include directive is kept as
// a comment, and each part read from a file starts with a "# file:line" comment naming where it comes from.
func renderDump(config *rules.Config) string {
	d := &dumper{}
	d.nodes(config.Nodes, 0)
	return d.b.String()
}

// nodes writes statements at an indent depth
func (d *dumper) nodes(nodes []*rules.Node, depth int) {
	indent := strings.Repeat("    ", depth)
	for _, n := range nodes {
		if n.File != d.file {
			fmt.Fprintf(&d.b, "%s# %s:%d\n", indent, commentPath(n.File), n.Line)
			d.file = n.File
		}

		text := rawTokens(n)
		switch {
		case n.IsLuaBlock:
			fmt.Fprintf(&d.b, "%s%s {\n%s    # Lua code is not shown\n%s}\n", indent, text, indent, indent)
		case n.IsBlock && len(n.Children) == 0:
			fmt.Fprintf(&d.b, "%s%s {}\n", indent, text)
		case n.IsBlock:
			fmt.Fprintf(&d.b, "%s%s {\n", indent, text)
			d.nodes(n.Children, depth+1)
			fmt.Fprintf(&d.b, "%s}\n", indent)
		case n.Name() == "include" && len(n.IncludedFiles) > 0:
			for _, line := range strings.Split(text+";", "\n") {
				fmt.Fprintf(&d.b, "%s# %s\n", indent, line)
			}
			d.nodes(n.Children, depth)
		default:
			fmt.Fprintf(&d.b, "%s%s;\n", indent, text)
		}
	}
}

// commentPath returns a file path for a comment, quoted when it holds a control character, so a file name cannot end
// the comment and add a statement
func commentPath(path string) string {
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return strconv.Quote(path)
		}
	}
	return path
}

// rawTokens returns a statement's tokens as written, joined by spaces
func rawTokens(n *rules.Node) string {
	raw := make([]string, 0, len(n.Tokens))
	for _, token := range n.Tokens {
		raw = append(raw, token.Raw)
	}
	return strings.Join(raw, " ")
}
