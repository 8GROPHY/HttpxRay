// Package signatures embeds the built-in signature packs.
package signatures

import "embed"

// FS holds the built-in packs.
//
//go:embed *.yaml
var FS embed.FS
