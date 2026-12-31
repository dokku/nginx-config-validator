package commands

import (
	"context"
	"os"
	"path/filepath"

	"github.com/dokku/nginx-config-validator/rules"
	"github.com/dokku/nginx-config-validator/validator"
)

// loadConfig reads a config and every include it names from the local filesystem, for parse and dump. The conf root
// defaults to the file's directory.
func loadConfig(ctx context.Context, file string, confRoot string) (*rules.Config, error) {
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

	config, err := validator.Load(ctx, validator.Input{FS: os.DirFS("/"), Entry: entry, ConfRoot: confRoot}, validator.DefaultLimits)
	if err != nil {
		return nil, couldNotCheck(err.Error(), nil)
	}
	return config, nil
}
