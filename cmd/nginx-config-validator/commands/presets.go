package commands

import (
	"fmt"
	"strings"

	"github.com/dokku/nginx-config-validator/presets"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
	"go.yaml.in/yaml/v3"
)

// PresetsShowCommand prints a built-in policy as a policy file
type PresetsShowCommand struct {
	command.Meta
}

// Name returns the command name
func (c *PresetsShowCommand) Name() string {
	return "presets show"
}

// Synopsis returns a one-line description
func (c *PresetsShowCommand) Synopsis() string {
	return "Prints a built-in policy as a policy file"
}

// Help returns the command help
func (c *PresetsShowCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *PresetsShowCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Start a policy file from the standard preset",
			Command:     fmt.Sprintf("%s %s standard > policy.yml", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *PresetsShowCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "preset",
			Description: fmt.Sprintf("the preset to print: %s", strings.Join(presets.Names, ", ")),
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *PresetsShowCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictSet(presets.Names...)
}

// FlagSet returns the command flags
func (c *PresetsShowCommand) FlagSet() *flag.FlagSet {
	return c.Meta.FlagSet(c.Name(), command.FlagSetClient)
}

// AutocompleteFlags completes the flags
func (c *PresetsShowCommand) AutocompleteFlags() complete.Flags {
	return c.Meta.AutocompleteFlags(command.FlagSetClient)
}

// Run runs the command
func (c *PresetsShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		name := arguments["preset"].StringValue()
		p, ok := presets.Named(name)
		if !ok {
			return command.NewUsageError("unknown preset %q, expected one of %s", name, strings.Join(presets.Names, ", "))
		}
		data, err := yaml.Marshal(p)
		if err != nil {
			return fmt.Errorf("unable to write the preset: %w", err)
		}
		c.Ui.Output(strings.TrimRight(string(data), "\n"))
		return nil
	})
}
