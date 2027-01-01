package commands

import (
	"context"
	"path/filepath"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

// loadConfig reads a config and every include it names from the local filesystem, for parse, dump and simulate. The
// conf root defaults to the file's directory, and blockContext is the block the file's top level sits in, main when
// empty.
func loadConfig(ctx context.Context, file string, confRoot string, blockContext string) (*rules.Config, error) {
	entry, err := filepath.Abs(file)
	if err != nil {
		return nil, couldNotCheck("unable to find the file", err)
	}
	if confRoot == "" {
		confRoot = filepath.Dir(entry)
	}
	if confRoot, err = filepath.Abs(confRoot); err != nil {
		return nil, couldNotCheck("unable to find the conf root", err)
	}

	config, err := validator.Load(ctx, validator.Input{FS: validator.RootFS("/"), Entry: entry, Context: blockContext, ConfRoot: confRoot}, validator.DefaultLimits)
	if err != nil {
		return nil, couldNotCheck(err.Error(), nil)
	}
	return config, nil
}
