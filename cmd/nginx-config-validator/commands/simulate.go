package commands

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/dokku/nginx-config-validator/simulate"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// SimulateCommand works out which server and location nginx picks for a request
type SimulateCommand struct {
	command.Meta

	context  string
	confRoot string
	prefix   string
	host     string
	method   string
	scheme   string
	address  string
	port     int
	format   string
}

// simulateContexts are the contexts simulate accepts
var simulateContexts = []string{"main", "http", "server"}

// simulateFormats are the formats simulate accepts
var simulateFormats = []string{"text", "json"}

// Name returns the command name
func (c *SimulateCommand) Name() string {
	return "simulate"
}

// Synopsis returns a one-line description
func (c *SimulateCommand) Synopsis() string {
	return "Shows which server and location nginx picks for a request"
}

// Help returns the command help
func (c *SimulateCommand) Help() string {
	return command.CommandHelp(c)
}

// Examples returns example invocations
func (c *SimulateCommand) Examples() []command.Example {
	return []command.Example{
		{
			Description: "Show where a request for /static/app.css goes",
			Command:     fmt.Sprintf("%s %s --host app.example.com /static/app.css /etc/nginx/nginx.conf", c.AppName(), c.Name()),
		},
	}
}

// Arguments returns the positional arguments
func (c *SimulateCommand) Arguments() []command.Argument {
	return []command.Argument{
		{
			Name:        "uri",
			Description: "the request target as sent in the request line, starting with /",
			Optional:    false,
			Type:        command.ArgumentString,
		},
		{
			Name:        "file",
			Description: "the config to simulate the request against",
			Optional:    false,
			Type:        command.ArgumentString,
		},
	}
}

// AutocompleteArgs completes the positional arguments
func (c *SimulateCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictFiles("*")
}

// FlagSet returns the command flags
func (c *SimulateCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.context, "context", "main", fmt.Sprintf("the block the file's top level sits in: %s", strings.Join(simulateContexts, ", ")))
	f.StringVar(&c.confRoot, "conf-root", "", "the directory relative includes resolve against (default: the file's directory)")
	f.StringVar(&c.prefix, "prefix", simulate.DefaultPrefix, "nginx's prefix, which relative root and alias paths resolve against")
	f.StringVar(&c.host, "host", "", "the Host header; empty sends an HTTP/1.0 request without one")
	f.StringVar(&c.method, "method", "GET", "the request method")
	f.StringVar(&c.scheme, "scheme", "http", "the scheme: http or https")
	f.StringVar(&c.address, "address", "0.0.0.0", "the local address the request arrives on")
	f.IntVar(&c.port, "port", 0, "the local port (default: 80 for http, 443 for https)")
	f.StringVar(&c.format, "format", "text", fmt.Sprintf("the output format: %s", strings.Join(simulateFormats, ", ")))
	return f
}

// AutocompleteFlags completes the flags
func (c *SimulateCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--context":   complete.PredictSet(simulateContexts...),
			"--conf-root": complete.PredictDirs("*"),
			"--prefix":    complete.PredictDirs("*"),
			"--host":      complete.PredictAnything,
			"--method":    complete.PredictSet("GET", "HEAD", "POST", "PUT", "DELETE"),
			"--scheme":    complete.PredictSet("http", "https"),
			"--address":   complete.PredictAnything,
			"--port":      complete.PredictAnything,
			"--format":    complete.PredictSet(simulateFormats...),
		},
	)
}

// Run runs the command
func (c *SimulateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		ctx := c.Meta.Context
		if ctx == nil {
			ctx = context.Background()
		}
		return c.run(ctx, arguments)
	})
}

func (c *SimulateCommand) run(ctx context.Context, arguments map[string]command.Argument) error {
	if !validFormat(c.format, simulateFormats) {
		return command.NewUsageError("unknown format %q, expected one of %s", c.format, strings.Join(simulateFormats, ", "))
	}
	if !validFormat(c.context, simulateContexts) {
		return command.NewUsageError("unknown context %q, expected one of %s", c.context, strings.Join(simulateContexts, ", "))
	}
	if c.scheme != "http" && c.scheme != "https" {
		return command.NewUsageError("unknown scheme %q, expected http or https", c.scheme)
	}

	uri := arguments["uri"].StringValue()
	if !strings.HasPrefix(uri, "/") {
		return command.NewUsageError("the uri %q must start with /", uri)
	}
	for i := 0; i < len(uri); i++ {
		if uri[i] <= ' ' || uri[i] == 0x7f {
			return command.NewUsageError("the uri %q holds a space or control character, which cannot be sent in a request line", uri)
		}
	}
	if c.address != "" {
		if _, err := netip.ParseAddr(c.address); err != nil {
			return command.NewUsageError("the address %q is not an IP address", c.address)
		}
	}
	if c.port < 0 || c.port > 65535 {
		return command.NewUsageError("the port %d is not between 1 and 65535", c.port)
	}

	config, err := loadConfig(ctx, arguments["file"].StringValue(), c.confRoot, c.context)
	if err != nil {
		return err
	}
	result, err := simulate.SimulateContext(ctx, config, simulate.Request{
		Host:    c.host,
		Method:  c.method,
		Scheme:  c.scheme,
		Address: c.address,
		Port:    c.port,
		URI:     uri,
	}, c.prefix)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return couldNotCheck(err.Error(), nil)
	}

	if c.format == "json" {
		return c.OutputJSON(result)
	}
	c.Ui.Output(strings.TrimRight(renderSimulate(result), "\n"))
	return nil
}

// renderSimulate returns a simulation result as text. Values from the request and config are quoted, so control
// characters show as escapes.
func renderSimulate(result *simulate.Result) string {
	var b strings.Builder
	if result.Status == 400 {
		b.WriteString("status: 400, nginx refuses the request\n")
		return b.String()
	}
	if result.Status == 414 {
		b.WriteString("status: 414, the request line is longer than nginx accepts\n")
		return b.String()
	}
	fmt.Fprintf(&b, "uri: %q\n", result.URI)
	if result.Args != "" {
		fmt.Fprintf(&b, "args: %q\n", result.Args)
	}
	if result.Server != nil {
		fmt.Fprintf(&b, "server: %q line %d (%s match)\n", result.Server.File, result.Server.Line, result.ServerMatch)
	} else {
		fmt.Fprintf(&b, "server: the only server (%s match)\n", result.ServerMatch)
	}
	if result.Location != nil {
		fmt.Fprintf(&b, "location: %q at %q line %d\n", result.Location.Text, result.Location.File, result.Location.Line)
	} else {
		b.WriteString("location: none, the server's own configuration\n")
	}
	if result.Status != 0 {
		fmt.Fprintf(&b, "status: %d\n", result.Status)
	}
	if result.Redirect != "" {
		fmt.Fprintf(&b, "redirect: %q\n", result.Redirect)
	}
	if result.Upstream != "" {
		fmt.Fprintf(&b, "upstream: %q\n", result.Upstream)
	}
	if result.Path != "" {
		fmt.Fprintf(&b, "path: %q\n", result.Path)
	}
	if result.TryFiles != "" {
		fmt.Fprintf(&b, "try_files first candidate: %q\n", result.TryFiles)
	}
	for _, unfilled := range result.Unfilled {
		fmt.Fprintf(&b, "not filled: %q\n", unfilled)
	}
	for _, statement := range result.NotFollowed {
		fmt.Fprintf(&b, "not followed: %q\n", statement)
	}
	return b.String()
}
