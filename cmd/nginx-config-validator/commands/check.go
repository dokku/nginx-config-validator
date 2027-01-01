package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dokku/nginx-config-validator/custom"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/report"
	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// ExitRefused is the exit code when the policy refuses the config
const ExitRefused = 1

// ExitCouldNotCheck is the exit code when the check could not finish, including an invalid policy file
const ExitCouldNotCheck = 3

// CheckCommand checks a config or fragment against a policy
type CheckCommand struct {
	command.Meta

	policyFile     string
	preset         string
	context        string
	confRoot       string
	captureContext []string
	format         string
}

// Name returns the command name
func (c *CheckCommand) Name() string {
	return "check"
}

// Synopsis returns a one-line description
func (c *CheckCommand) Synopsis() string {
	return "Checks an nginx config or fragment against a policy"
}

// Help returns the command help
func (c *CheckCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *CheckCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Check a full config",
			Command:     fmt.Sprintf("%s %s --policy policy.yml /etc/nginx/nginx.conf", c.AppName(), c.Name()),
		},
		{
			Description: "Check a full config against the standard preset",
			Command:     fmt.Sprintf("%s %s --preset standard /etc/nginx/nginx.conf", c.AppName(), c.Name()),
		},
		{
			Description: "Check a fragment included into a server block, as SARIF",
			Command:     fmt.Sprintf("%s %s --policy policy.yml --context server --conf-root /etc/nginx --format sarif app.conf", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *CheckCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "file",
			Description: "the config or fragment to check",
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *CheckCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictFiles("*")
}

// FlagSet returns the command flags
func (c *CheckCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.policyFile, "policy", "", "the policy file, YAML or JSON")
	f.StringVar(&c.preset, "preset", "", fmt.Sprintf("a built-in policy instead of --policy: %s", strings.Join(presets.Names, ", ")))
	f.StringVar(&c.context, "context", "main", fmt.Sprintf("the block the file's top level sits in: %s", strings.Join(validator.Contexts, ", ")))
	f.StringVar(&c.confRoot, "conf-root", "", "the directory relative paths resolve against (default: the file's directory)")
	f.StringSliceVar(&c.captureContext, "capture-context", []string{}, "a file whose regexes set captures for this one, without being checked; repeatable")
	f.StringVar(&c.format, "format", "text", fmt.Sprintf("the output format: %s", strings.Join(report.Formats, ", ")))
	return f
}

// AutocompleteFlags completes the flags
func (c *CheckCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--policy":          complete.PredictFiles("*"),
			"--preset":          complete.PredictSet(presets.Names...),
			"--context":         complete.PredictSet(validator.Contexts...),
			"--conf-root":       complete.PredictDirs("*"),
			"--capture-context": complete.PredictFiles("*"),
			"--format":          complete.PredictSet(report.Formats...),
		},
	)
}

// Run runs the command
func (c *CheckCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ctx := c.Meta.Context
		if ctx == nil {
			ctx = context.Background()
		}
		return c.run(ctx, arguments)
	})
}

func (c *CheckCommand) run(ctx context.Context, arguments map[string]command.Argument) error {
	if c.policyFile == "" && c.preset == "" {
		return command.NewUsageError("--policy or --preset is required")
	}
	if c.policyFile != "" && c.preset != "" {
		return command.NewUsageError("--policy and --preset cannot be used together")
	}
	if c.preset != "" && !validFormat(c.preset, presets.Names) {
		return command.NewUsageError("unknown preset %q, expected one of %s", c.preset, strings.Join(presets.Names, ", "))
	}
	if !validFormat(c.format, report.Formats) {
		return command.NewUsageError("unknown format %q, expected one of %s", c.format, strings.Join(report.Formats, ", "))
	}

	entry, err := filepath.Abs(arguments["file"].StringValue())
	if err != nil {
		return couldNotCheck("unable to find the file", err)
	}
	confRoot := c.confRoot
	if confRoot == "" {
		confRoot = filepath.Dir(entry)
	}
	if confRoot, err = filepath.Abs(confRoot); err != nil {
		return couldNotCheck("unable to find the conf root", err)
	}
	captureContext := []string{}
	for _, file := range c.captureContext {
		abs, err := filepath.Abs(file)
		if err != nil {
			return couldNotCheck("unable to find a capture context file", err)
		}
		captureContext = append(captureContext, abs)
	}

	p, err := c.loadPolicy()
	if err != nil {
		return err
	}

	result, err := validator.Check(ctx, validator.Input{
		FS:             validator.RootFS("/"),
		Entry:          entry,
		Context:        c.context,
		ConfRoot:       confRoot,
		CaptureContext: captureContext,
	}, p)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return couldNotCheck(err.Error(), nil)
	}

	var out strings.Builder
	baseDir, _ := os.Getwd()
	if err := report.Write(&out, c.format, result, report.Options{Catalog: reportCatalog(p), Version: c.Version(), Quiet: c.IsQuiet(), BaseDir: baseDir}); err != nil {
		return couldNotCheck("unable to write the report", err)
	}
	if text := strings.TrimRight(out.String(), "\n"); text != "" {
		c.Ui.Output(text)
	}

	if !result.Allowed {
		return &command.ExitStatus{Code: ExitRefused}
	}
	return nil
}

// reportCatalog returns the rules a report describes: the built-in rules and the policy's custom rules. The policy's
// custom rules compiled when it loaded, so an error here cannot happen and leaves them out.
func reportCatalog(p *policy.Policy) []rules.Rule {
	catalog := rules.Catalog()
	customRules, err := custom.Compile(p.CustomRules)
	if err != nil {
		return catalog
	}
	return append(catalog, customRules...)
}

// loadPolicy returns the preset named by --preset, or the policy file named by --policy
func (c *CheckCommand) loadPolicy() (*policy.Policy, error) {
	if c.preset != "" {
		p, _ := presets.Named(c.preset)
		return p, nil
	}
	f, err := os.Open(c.policyFile)
	if err != nil {
		return nil, couldNotCheck(fmt.Sprintf("unable to read the policy %s", c.policyFile), err)
	}
	defer f.Close()
	p, err := validator.LoadPolicy(f)
	if err != nil {
		return nil, couldNotCheck(err.Error(), nil)
	}
	return p, nil
}

// couldNotCheck returns an error that exits with ExitCouldNotCheck
func couldNotCheck(message string, err error) error {
	return &command.UserError{Message: message, Code: ExitCouldNotCheck, Err: err}
}

// validFormat returns whether a format is one of the allowed ones
func validFormat(format string, formats []string) bool {
	for _, allowed := range formats {
		if format == allowed {
			return true
		}
	}
	return false
}
