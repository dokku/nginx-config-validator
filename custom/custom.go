// Package custom compiles and runs the policy's custom rules, which are written in CEL.
package custom

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/interpreter"
	"github.com/dokku/nginx-config-validator/internal/textescape"
	"github.com/dokku/nginx-config-validator/policy"
	"github.com/dokku/nginx-config-validator/rules"
)

// CostLimit is the most a custom rule's expression may cost in one evaluation, in cel-go's cost units. Going over it
// stops the check with an error.
const CostLimit uint64 = 100000

// CheckCostBudget is the most all custom rules together may cost in one check, in cel-go's cost units. Going over it
// stops the check with an error. It is a variable so tests can lower it.
var CheckCostBudget uint64 = 10000000

// blockPath returns a statement's block path. It is a variable so tests can count calls.
var blockPath = func(n *rules.Node, root []string) []string {
	return n.BlockPath(root)
}

// costKey is where a check's running custom rule cost is kept in rules.Context.Data
const costKey = "custom-rules-cost"

// DocsURL is the docs page every custom rule's findings link to
const DocsURL = "https://github.com/dokku/nginx-config-validator/blob/main/docs/custom-rules.md"

// environment returns the CEL environment expressions are compiled in, with the statement's fields as variables
var environment = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("name", cel.StringType),
		cel.Variable("args", cel.ListType(cel.StringType)),
		cel.Variable("file", cel.StringType),
		cel.Variable("line", cel.IntType),
		cel.Variable("block_path", cel.ListType(cel.StringType)),
	)
})

// programs caches compiled expressions by their source, since a policy is compiled when it loads and again when it
// is checked
var programs sync.Map

// Rule is a compiled custom rule
type Rule struct {
	config  policy.CustomRule
	program cel.Program
}

// Compile compiles every custom rule of a policy. A syntax error, a type error or an expression that does not return
// a bool is an error.
func Compile(configs []policy.CustomRule) ([]rules.Rule, error) {
	compiled := make([]rules.Rule, 0, len(configs))
	errs := []string{}
	for i, config := range configs {
		program, err := compile(config.Expr)
		if err != nil {
			errs = append(errs, fmt.Sprintf("custom_rules[%d] %s: %v", i, config.ID, err))
			continue
		}
		compiled = append(compiled, &Rule{config: config, program: program})
	}
	if len(errs) > 0 {
		lines := textescape.Lines{"invalid policy:"}
		for _, problem := range errs {
			lines = append(lines, "  "+problem)
		}
		return nil, lines
	}
	return compiled, nil
}

// compile returns the program for an expression, from the cache when it was compiled before
func compile(expr string) (cel.Program, error) {
	if program, ok := programs.Load(expr); ok {
		return program.(cel.Program), nil
	}

	env, err := environment()
	if err != nil {
		return nil, err
	}
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("the expression does not compile: %w", issues.Err())
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, fmt.Errorf("the expression must return a bool, not %s", ast.OutputType())
	}
	program, err := env.Program(ast, cel.CostLimit(CostLimit), cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		return nil, fmt.Errorf("the expression does not compile: %w", err)
	}

	programs.Store(expr, program)
	return program, nil
}

// Meta returns the rule's metadata from its policy entry
func (r *Rule) Meta() rules.Meta {
	var subscribes []string
	if len(r.config.Directives) > 0 {
		subscribes = r.config.Directives
	}
	return rules.Meta{
		ID:            r.config.ID,
		Risk:          r.config.Risk,
		DefaultAction: r.config.Action,
		Summary:       r.config.Message,
		Subscribes:    subscribes,
		Docs:          DocsURL,
	}
}

// Statement evaluates the expression for one statement. A true result is a finding, a runtime error is a finding with
// the error in its message, and going over the cost limit stops the check.
func (r *Rule) Statement(c *rules.Context, n *rules.Node) {
	if n.InValueBlock || c.Err() != nil {
		return
	}

	args := n.Args()
	if args == nil {
		args = []string{}
	}
	var pathCost uint64
	out, details, err := r.program.Eval(map[string]any{
		"name": n.Name(),
		"args": args,
		"file": n.File,
		"line": int64(n.Line),
		"block_path": func() any {
			path := blockPath(n, c.Config.Root)
			pathCost += uint64(len(path))
			return path
		},
	})
	statement := strings.TrimSpace(n.Name() + " " + strings.Join(args, " "))
	cost := pathCost
	if details != nil && details.ActualCost() != nil {
		cost += *details.ActualCost()
	}
	if cost < 1 {
		cost = 1
	}
	total, _ := c.Data[costKey].(uint64)
	total += cost
	c.Data[costKey] = total
	if total > CheckCostBudget {
		c.Fail(fmt.Errorf("custom rules went over their cost budget of %d for one check at %s:%d", CheckCostBudget, n.File, n.Line))
		return
	}
	if err != nil {
		if overCostLimit(err) {
			c.Fail(fmt.Errorf("custom rule %s went over its cost limit of %d at %s:%d", r.config.ID, CostLimit, n.File, n.Line))
			return
		}
		c.Report(n, "%s: the expression failed on %s: %s (custom rule %s in custom_rules)", r.config.Message, textescape.Quote(statement), textescape.Quote(err.Error()), r.config.ID)
		return
	}

	violated, ok := out.Value().(bool)
	if !ok {
		c.Report(n, "%s: the expression returned %v on %s, not a bool (custom rule %s in custom_rules)", r.config.Message, out.Value(), textescape.Quote(statement), r.config.ID)
		return
	}
	if violated {
		c.Report(n, "%s: %s (custom rule %s in custom_rules)", r.config.Message, textescape.Quote(statement), r.config.ID)
	}
}

// Finish does nothing, since custom rules only see statements
func (r *Rule) Finish(c *rules.Context) {}

// overCostLimit returns whether an evaluation error is cel-go's cost limit cancellation
func overCostLimit(err error) bool {
	var cancelled interpreter.EvalCancelledError
	if errors.As(err, &cancelled) {
		return cancelled.Cause == interpreter.CostLimitExceeded
	}
	var cancelledPtr *interpreter.EvalCancelledError
	if errors.As(err, &cancelledPtr) {
		return cancelledPtr.Cause == interpreter.CostLimitExceeded
	}
	return false
}
