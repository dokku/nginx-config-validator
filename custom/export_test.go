package custom

import "github.com/dokku/nginx-config-validator/rules"

// CountBlockPaths counts the block paths custom rules build until the returned function restores the real one
func CountBlockPaths(count *int) func() {
	saved := blockPath
	blockPath = func(n *rules.Node, root []string) []string {
		*count++
		return saved(n, root)
	}
	return func() { blockPath = saved }
}
