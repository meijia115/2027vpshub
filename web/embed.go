// Package web embeds the production Vite build so the target VPS needs only the
// Go binary — no Node, npm, Python, or frontend source.
package web

import (
	"embed"
	"fmt"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built frontend rooted at its dist directory.
func Dist() (fs.FS, error) {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil, fmt.Errorf("open embedded web/dist: %w", err)
	}
	return sub, nil
}
