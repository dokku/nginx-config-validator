// Package paths checks whether absolute nginx paths lie inside allowed directories.
package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/dokku/nginx-config-validator/internal/textescape"
)

// Mode says how a path is compared with a directory
type Mode string

const (
	// Resolve follows symlinks through the filesystem, including dangling ones, before comparing
	Resolve Mode = "resolve"

	// Lexical compares cleaned text only, for paths that exist inside another filesystem
	Lexical Mode = "lexical"
)

// MaxSymlinkDepth is the number of symlinks followed while resolving one path
const MaxSymlinkDepth = 40

// Checker compares paths with directories through a filesystem rooted at /
type Checker struct {
	FS   fs.FS
	Mode Mode
}

// Resolve returns the path with every symlink in its longest existing prefix followed, including dangling symlinks,
// and the rest appended. In Lexical mode it returns the cleaned path. The path must be absolute.
func (c Checker) Resolve(value string) (string, error) {
	if !strings.HasPrefix(value, "/") {
		return "", fmt.Errorf("path %s is not absolute", value)
	}

	if c.Mode == Lexical {
		return path.Clean(value), nil
	}
	if c.Mode != Resolve {
		return "", fmt.Errorf("unknown path mode %s", textescape.Quote(string(c.Mode)))
	}

	links, ok := c.FS.(fs.ReadLinkFS)
	if !ok {
		return "", errors.New("resolving symlinks needs a filesystem that implements io/fs.ReadLinkFS")
	}

	return resolve(links, value)
}

// resolve walks a path one component at a time, following symlinks, and returns the physical path
func resolve(fsys fs.ReadLinkFS, value string) (string, error) {
	queue := splitComponents(value)
	resolved := "/"
	depth := 0

	for len(queue) > 0 {
		component := queue[0]
		queue = queue[1:]

		switch component {
		case ".":
			continue
		case "..":
			resolved = path.Dir(resolved)
			continue
		}

		candidate := path.Join(resolved, component)
		info, err := fsys.Lstat(fsPath(candidate))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
				return path.Join(append([]string{candidate}, queue...)...), nil
			}
			return "", fmt.Errorf("unable to read %s: %w", candidate, err)
		}

		if info.Mode()&fs.ModeSymlink == 0 {
			resolved = candidate
			continue
		}

		depth++
		if depth > MaxSymlinkDepth {
			return "", fmt.Errorf("too many symlinks resolving %s", value)
		}

		target, err := fsys.ReadLink(fsPath(candidate))
		if err != nil {
			return "", fmt.Errorf("unable to read the symlink %s: %w", candidate, err)
		}
		if strings.HasPrefix(target, "/") {
			resolved = "/"
		}
		queue = append(splitComponents(target), queue...)
	}

	return resolved, nil
}

// splitComponents splits a path into its non-empty components
func splitComponents(value string) []string {
	components := []string{}
	for _, component := range strings.Split(value, "/") {
		if component != "" {
			components = append(components, component)
		}
	}
	return components
}

// fsPath converts an absolute path to an io/fs path
func fsPath(value string) string {
	trimmed := strings.TrimPrefix(value, "/")
	if trimmed == "" {
		return "."
	}
	return trimmed
}

// Within returns whether a path lies inside one of the directories. When strict is false the directory itself also
// counts. Both the path and the directories are resolved in the checker's mode. A directory written as / holds every
// path, but one that only resolves to /, such as a symlink to /, is skipped, since a policy entry like that would allow
// files anywhere without saying so.
func (c Checker) Within(value string, dirs []string, strict bool) (bool, error) {
	resolved, err := c.Resolve(value)
	if err != nil {
		return false, err
	}

	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		root, err := c.Resolve(dir)
		if err != nil {
			return false, err
		}
		if root == "/" && path.Clean(dir) != "/" {
			continue
		}
		if contains(root, resolved, strict) {
			return true, nil
		}
	}
	return false, nil
}

// contains returns whether a resolved path lies inside a resolved root
func contains(root string, value string, strict bool) bool {
	if value == root {
		return !strict
	}
	if root == "/" {
		return true
	}
	return strings.HasPrefix(value, root+"/")
}
