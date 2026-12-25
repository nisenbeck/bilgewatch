// Package web contains the files of the web interface.
package web

import "embed"

//go:embed *.html *.js *.css *.svg fonts
var Files embed.FS
