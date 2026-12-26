// Package webui serves the build-time Tailwind stylesheet and Quince brand
// files shared by the UI pages.
package webui

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"net/http"
	"path"
)

//go:embed assets/ui.css assets/cost.js assets/anchor.js assets/quince-logo-dark.svg assets/quince-mark.svg assets/favicon.ico assets/quince-social.png
var assets embed.FS

// Public lists the files available to signed-out visitors and link previews.
var Public = []string{"/assets/ui.css", "/assets/cost.js", "/assets/anchor.js", "/assets/quince-logo-dark.svg", "/assets/quince-mark.svg", "/favicon.ico", "/assets/quince-social.png"}

// VersionedURL lets browsers reuse embedded files until their contents change.
func VersionedURL(fs embed.FS, url string) string {
	b, err := fs.ReadFile("assets/" + path.Base(url))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%s?v=%.8x", url, sha256.Sum256(b))
}

var urls = func() map[string]string {
	m := make(map[string]string)
	for _, url := range Public {
		m[url] = VersionedURL(assets, url)
	}
	return m
}()

var Logo = urls["/assets/quince-logo-dark.svg"]

// Head links the stylesheet and icons from every page's <head>.
var Head = `<meta name="theme-color" content="#123e30"><link rel="icon" href="` + urls["/favicon.ico"] + `" sizes="32x32"><link rel="icon" href="` + urls["/assets/quince-mark.svg"] + `" type="image/svg+xml"><link rel="stylesheet" href="` + urls["/assets/ui.css"] + `">`

// Asset serves one of the Public files, by its base name.
func Asset(w http.ResponseWriter, r *http.Request) {
	if r.URL.RequestURI() == urls[r.URL.Path] {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, assets, "assets/"+path.Base(r.URL.Path))
}
