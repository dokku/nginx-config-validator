// Command nginx-config-validator checks nginx configs against a policy.
package main

import (
	"context"
	"os"

	"github.com/dokku/nginx-config-validator/cmd/nginx-config-validator/commands"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
)

// AppName is the name of the cli tool
var AppName = "nginx-config-validator"

// Version is set at build time
var Version string

func main() {
	os.Exit(Run(os.Args[1:]))
}

// Run executes the given subcommand and returns its exit code
func Run(args []string) int {
	return command.Main(context.Background(), AppName, Version, args, Commands)
}

// Commands returns the implemented commands
func Commands(ctx context.Context, meta command.Meta) map[string]cli.CommandFactory {
	return map[string]cli.CommandFactory{
		"check": func() (cli.Command, error) {
			return &commands.CheckCommand{Meta: meta}, nil
		},
		"dump": func() (cli.Command, error) {
			return &commands.DumpCommand{Meta: meta}, nil
		},
		"explain": func() (cli.Command, error) {
			return &commands.ExplainCommand{Meta: meta}, nil
		},
		"parse": func() (cli.Command, error) {
			return &commands.ParseCommand{Meta: meta}, nil
		},
		"lsp": func() (cli.Command, error) {
			return &commands.LSPCommand{Meta: meta}, nil
		},
		"presets show": func() (cli.Command, error) {
			return &commands.PresetsShowCommand{Meta: meta}, nil
		},
		"rules": func() (cli.Command, error) {
			return &commands.RulesCommand{Meta: meta}, nil
		},
		"simulate": func() (cli.Command, error) {
			return &commands.SimulateCommand{Meta: meta}, nil
		},
		"version": func() (cli.Command, error) {
			return &command.VersionCommand{Meta: meta}, nil
		},
	}
}
