package commands

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// ParseCommand prints a config's statements as JSON, with includes expanded
type ParseCommand struct {
	command.Meta

	confRoot string
}

// parsedStatement is one statement as the parse command prints it
type parsedStatement struct {
	Name          string              `json:"name"`
	Args          []string            `json:"args"`
	File          string              `json:"file"`
	Line          int                 `json:"line"`
	Block         *[]*parsedStatement `json:"block,omitempty"`
	LuaBlock      bool                `json:"lua_block,omitempty"`
	IncludedFiles []string            `json:"included_files,omitempty"`
	Included      []*parsedStatement  `json:"included,omitempty"`
}

// parsedConfig is the parse command's output
type parsedConfig struct {
	Entry      string             `json:"entry"`
	Files      []string           `json:"files"`
	Statements []*parsedStatement `json:"statements"`
}

// Name returns the command name
func (c *ParseCommand) Name() string {
	return "parse"
}

// Synopsis returns a one-line description
func (c *ParseCommand) Synopsis() string {
	return "Prints a config's statements as JSON, with includes expanded"
}

// Help returns the command help
func (c *ParseCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *ParseCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Print the statements of a full config and its includes",
			Command:     fmt.Sprintf("%s %s /etc/nginx/nginx.conf", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *ParseCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "file",
			Description: "the config or fragment to parse",
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *ParseCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictFiles("*")
}

// FlagSet returns the command flags
func (c *ParseCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.confRoot, "conf-root", "", "the directory relative includes resolve against (default: the file's directory)")
	return f
}

// AutocompleteFlags completes the flags
func (c *ParseCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--conf-root": complete.PredictDirs("*")},
	)
}

// Run runs the command
func (c *ParseCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ctx := c.Meta.Context
		if ctx == nil {
			ctx = context.Background()
		}
		config, err := loadConfig(ctx, arguments["file"].StringValue(), c.confRoot, "")
		if err != nil {
			return err
		}
		out, err := renderParse(config)
		if err != nil {
			return couldNotCheck("unable to write the statements", err)
		}
		c.Ui.Output(string(out))
		return nil
	})
}

// renderParse returns a loaded config's statements as indented JSON
func renderParse(config *rules.Config) ([]byte, error) {
	files := config.Files
	if files == nil {
		files = []string{}
	}
	return json.MarshalIndent(parsedConfig{Entry: config.Entry, Files: files, Statements: parsedStatements(config.Nodes)}, "", "  ")
}

// parsedStatements converts nodes to the parse command's statements
func parsedStatements(nodes []*rules.Node) []*parsedStatement {
	statements := make([]*parsedStatement, 0, len(nodes))
	for _, n := range nodes {
		args := n.Args()
		if args == nil {
			args = []string{}
		}
		statement := &parsedStatement{Name: n.Name(), Args: args, File: n.File, Line: n.Line, LuaBlock: n.IsLuaBlock}
		if n.IsBlock {
			block := parsedStatements(n.Children)
			statement.Block = &block
		} else if len(n.IncludedFiles) > 0 {
			statement.IncludedFiles = n.IncludedFiles
			statement.Included = parsedStatements(n.Children)
		}
		statements = append(statements, statement)
	}
	return statements
}
