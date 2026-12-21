//go:build !gonetik_pro

package webui

import (
	"io/fs"

	"github.com/go-chi/chi/v5"
)

func (u *ui) registerForwarders(chi.Router) {}

func proAssets() []fs.FS { return nil }
