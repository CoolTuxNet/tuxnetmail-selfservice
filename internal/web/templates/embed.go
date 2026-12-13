package templates

import "embed"

// FS embeds the HTML templates and static CSS assets into the compiled binary.
//
//go:embed *.html static/*
var FS embed.FS
