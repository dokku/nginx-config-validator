// Package docs embeds the rule docs pages, so the CLI's explain command can show them.
package docs

import "embed"

// Rules holds docs/rules/<id>.md for every built-in rule
//
//go:embed rules/*.md
var Rules embed.FS
