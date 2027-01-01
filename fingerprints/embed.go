// Package fingerprints embeds the built-in technology catalogue.
package fingerprints

import "embed"

// FS holds one file per technology category.
//
//go:embed *.yaml
var FS embed.FS
