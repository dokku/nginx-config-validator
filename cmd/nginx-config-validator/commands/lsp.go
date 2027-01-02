package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/dokku/nginx-config-validator/lsp"
	"github.com/dokku/nginx-config-validator/validator"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// LSPCommand runs a language server over stdin and stdout
type LSPCommand struct {
	command.Meta

	policyFile string
	context    string
	confRoot   string

	// stdin and stdout default to the process's, and are set by tests
	stdin  io.Reader
	stdout io.Writer
}

// Name returns the command name
func (c *LSPCommand) Name() string {
	return "lsp"
}

// Synopsis returns a one-line description
func (c *LSPCommand) Synopsis() string {
	return "Runs a language server that checks files as they are edited"
}

// Help returns the command help
func (c *LSPCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *LSPCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Check files included into a server block as they are edited",
			Command:     fmt.Sprintf("%s %s --policy policy.yml --context server --conf-root /etc/nginx", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *LSPCommand) Arguments() []command.Argument {
	return []command.Argument{}
}

// AutocompleteArgs completes the positional arguments
func (c *LSPCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictNothing
}

// FlagSet returns the command flags
func (c *LSPCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.policyFile, "policy", "", "the policy file, YAML or JSON")
	f.StringVar(&c.context, "context", "main", fmt.Sprintf("the block each file's top level sits in: %s", strings.Join(validator.Contexts, ", ")))
	f.StringVar(&c.confRoot, "conf-root", "", "the directory relative paths resolve against (default: each file's directory)")
	return f
}

// AutocompleteFlags completes the flags
func (c *LSPCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--policy":    complete.PredictFiles("*"),
			"--context":   complete.PredictSet(validator.Contexts...),
			"--conf-root": complete.PredictDirs("*"),
		},
	)
}

// Run runs the command
func (c *LSPCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ctx := c.Meta.Context
		if ctx == nil {
			ctx = context.Background()
		}
		return c.run(ctx)
	})
}

func (c *LSPCommand) run(ctx context.Context) error {
	if c.policyFile == "" {
		return command.NewUsageError("--policy is required")
	}
	if !validFormat(c.context, validator.Contexts) {
		return command.NewUsageError("unknown context %q, expected one of %s", c.context, strings.Join(validator.Contexts, ", "))
	}
	confRoot := c.confRoot
	if confRoot != "" {
		abs, err := filepath.Abs(confRoot)
		if err != nil {
			return couldNotCheck("unable to find the conf root", err)
		}
		confRoot = abs
	}

	f, err := os.Open(c.policyFile)
	if err != nil {
		return couldNotCheck(fmt.Sprintf("unable to read the policy %s", c.policyFile), err)
	}
	defer f.Close()
	p, err := validator.LoadPolicy(f)
	if err != nil {
		return couldNotCheck(err.Error(), nil)
	}

	stdin, stdout := c.stdin, c.stdout
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	reader, writer := io.Pipe()
	go func() {
		_, err := io.Copy(writer, stdin)
		_ = writer.CloseWithError(err)
	}()

	overlay := lsp.NewOverlay(validator.RootFS("/").(fs.ReadLinkFS))
	err = lsp.Serve(ctx, stdio{reader: reader, Writer: stdout}, overlay, lsp.Options{
		Policy:   p,
		Context:  c.context,
		ConfRoot: confRoot,
		Version:  c.Version(),
	})
	if errors.Is(err, lsp.ErrExitWithoutShutdown) {
		return &command.ExitStatus{Code: 1}
	}
	if err != nil {
		return couldNotCheck("the language server stopped", err)
	}
	return nil
}

// stdio is stdin, read through a pipe, and stdout as one stream. Closing it closes the pipe, which ends a read that
// is waiting on stdin, and leaves the process's stdin and stdout open.
type stdio struct {
	reader *io.PipeReader
	io.Writer
}

// Read reads stdin through the pipe
func (s stdio) Read(p []byte) (int, error) {
	return s.reader.Read(p)
}

// Close closes the pipe
func (s stdio) Close() error {
	return s.reader.Close()
}
