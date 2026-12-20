//go:build !gonetik_home && !gonetik_pro

package webui

import (
	"github.com/go-chi/chi/v5"
	"io/fs"
)

func (u *ui) registerCertificateInventory(chi.Router) {}

func homeAssets() []fs.FS { return nil }
