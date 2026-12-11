package webui

import (
	"bytes"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

type assetBundle struct {
	fs.FS
	modules []fs.FS
}

var assets = assetBundle{FS: baseAssets, modules: append(homeAssets(), proAssets()...)}

// ReadFile assembles only modules compiled into this executable. The same
// bytes are used for the content fingerprint and HTTP response.
func (a assetBundle) ReadFile(name string) ([]byte, error) {
	data, err := fs.ReadFile(a.FS, name)
	if err != nil || (name != "static/app.js" && name != "static/app.css") {
		return data, err
	}
	var extra []byte
	for _, module := range a.modules {
		part, err := fs.ReadFile(module, name)
		if err != nil {
			return nil, err
		}
		extra = append(extra, '\n')
		extra = append(extra, part...)
	}
	if strings.HasSuffix(name, ".js") {
		return bytes.Replace(data, []byte("/* gonetik:optional-scripts */"), extra, 1), nil
	}
	return append(data, extra...), nil
}
func serveEditionAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := assets.ReadFile(name)
		if err != nil {
			http.Error(w, "asset unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	}
}
