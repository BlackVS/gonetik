//go:build !gonetik_pro

package webui

import "io/fs"

func proAssets() []fs.FS { return nil }
