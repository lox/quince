// Package webui serves the build-time Tailwind stylesheet and Quince brand
// files shared by the UI pages.
package webui

import (
	"embed"
	"net/http"
	"path"
)

//go:embed assets/ui.css assets/quince-logo-dark.svg assets/quince-mark.svg assets/favicon.ico
var assets embed.FS

// Public lists the only files served without a session: sign-in needs them
// before one exists. Authenticated UI assets are served elsewhere.
var Public = []string{"/assets/ui.css", "/assets/quince-logo-dark.svg", "/assets/quince-mark.svg", "/favicon.ico"}

// Head links the stylesheet and icons from every page's <head>.
const Head = `<meta name="theme-color" content="#123e30"><link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/assets/quince-mark.svg" type="image/svg+xml"><link rel="stylesheet" href="/assets/ui.css">`

// Asset serves one of the Public files, by its base name.
func Asset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFileFS(w, r, assets, "assets/"+path.Base(r.URL.Path))
}
