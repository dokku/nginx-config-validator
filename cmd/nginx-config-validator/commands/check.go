package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dokku/nginx-config-validator/custom"
	"github.com/dokku/nginx-config-validator/internal/sandbox"
	"github.com/dokku/nginx-config-validator/internal/textescape"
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

// DockerBinary is the docker binary --sandbox-test runs, docker on PATH when empty
var DockerBinary = ""

// SandboxDocsURL is the docs page findings of --sandbox-test link to
const SandboxDocsURL = "https://github.com/dokku/nginx-config-validator/blob/main/docs/sandbox-test.md"

// CheckCommand checks a config or fragment against a policy
type CheckCommand struct {
	command.Meta

	policyFile     string
	preset         string
	context        string
	confRoot       string
	captureContext []string
	format         string
	sandboxTest    bool
	image          string
	network        string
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
			Description: "Check a config, then run nginx -t on it in a throwaway container with no network",
			Command:     fmt.Sprintf("%s %s --preset standard --sandbox-test --network none /etc/nginx/nginx.conf", c.AppName(), c.Name()),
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
	f.BoolVar(&c.sandboxTest, "sandbox-test", false, "run nginx -t in a throwaway container after the policy allows the config")
	f.StringVar(&c.image, "image", "", "the nginx image for --sandbox-test (default: nginx:<nginx.max>, or nginx:mainline)")
	f.StringVar(&c.network, "network", "bridge", "the container network for --sandbox-test: bridge, none")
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
			"--network":         complete.PredictSet(sandbox.Networks...),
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
	if !validFormat(c.network, sandbox.Networks) {
		return command.NewUsageError("unknown network %q, expected one of %s", c.network, strings.Join(sandbox.Networks, ", "))
	}
	if !c.sandboxTest && (c.image != "" || c.network != "bridge") {
		return command.NewUsageError("--image and --network need --sandbox-test")
	}
	if strings.HasPrefix(c.image, "-") {
		return command.NewUsageError("invalid image %q", c.image)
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
		return couldNotCheckFor(err)
	}

	if result.Allowed && c.sandboxTest {
		if err := c.runSandbox(ctx, p, result, entry, confRoot); err != nil {
			return err
		}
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

// runSandbox runs nginx -t on an allowed config and adds a refusing finding to the report when nginx refuses it
func (c *CheckCommand) runSandbox(ctx context.Context, p *policy.Policy, result *validator.Report, entry string, confRoot string) error {
	opts := sandbox.Options{
		Docker:    DockerBinary,
		Image:     c.image,
		Network:   c.network,
		Entry:     entry,
		Context:   c.context,
		ConfRoot:  confRoot,
		Files:     result.Files,
		ReadPaths: result.ReadPaths,
		ServeDirs: p.Paths.Serve,
		WriteDirs: append(append([]string{}, p.Paths.Log...), p.Paths.Cache...),
		UID:       os.Getuid(),
		GID:       os.Getgid(),
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		opts.IPv6 = true
	}
	if opts.Image == "" {
		opts.Image = sandbox.DefaultImage(p.Nginx.Max)
		if p.Nginx.Distro != "" {
			_, tag, err := sandbox.DistroDockerfile(p.Nginx.Distro)
			if err != nil {
				return couldNotCheckFor(err)
			}
			opts.Image = tag
		}
	}

	if err := opts.Prepare(ctx, p.Nginx.Distro); err != nil {
		return sandboxError(err)
	}
	dirs, err := opts.BuildDirs(ctx)
	if err != nil {
		return sandboxError(err)
	}
	opts.ImageDirs = dirs
	outcome, err := opts.Run(ctx)
	if err != nil {
		return sandboxError(err)
	}
	if outcome.Passed {
		return nil
	}
	result.Allowed = false
	for _, message := range outcome.Messages(entry) {
		text := "nginx -t refused the config: " + message.Text
		if opts.UID == 0 && strings.Contains(message.Text, "Permission denied") {
			text += fmt.Sprintf("; nginx -t runs as uid %d when the check runs as root, so every file the config reads must be readable by that user", sandbox.NobodyID)
		}
		result.Findings = append(result.Findings, validator.Finding{
			RuleID:  "sandbox-test",
			Risk:    policy.RiskHigh,
			Action:  policy.ActionRefuse,
			Message: textescape.Message(text),
			File:    message.File,
			Line:    message.Line,
			DocsURL: SandboxDocsURL,
		})
	}
	return nil
}

// sandboxError returns the exit for an error of the sandbox: a cancelled context as it is, anything else as could not
// check
func sandboxError(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	return couldNotCheckFor(fmt.Errorf("--sandbox-test could not run nginx -t: %w", err))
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
		return nil, couldNotCheckFor(err)
	}
	return p, nil
}

// couldNotCheck returns an error that exits with ExitCouldNotCheck. The message and the cause are escaped as output
// text is, since they can name files
func couldNotCheck(message string, err error) error {
	var cause error
	if err != nil {
		cause = escapedError{err}
	}
	return &command.UserError{Message: textescape.Text(message), Code: ExitCouldNotCheck, Err: cause}
}

// couldNotCheckFor returns an error that exits with ExitCouldNotCheck with an error's text as its message, escaped
// as output text is (textescape.ErrorText), since it can name files and hold nginx's output
func couldNotCheckFor(err error) error {
	return &command.UserError{Message: textescape.ErrorText(err), Code: ExitCouldNotCheck}
}

// escapedError is an error whose text is escaped as output text is
type escapedError struct {
	err error
}

// Error returns the escaped text of the error
func (e escapedError) Error() string {
	return textescape.ErrorText(e.err)
}

// Unwrap returns the error
func (e escapedError) Unwrap() error {
	return e.err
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
