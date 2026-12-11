//go:build !gonetik_home && !gonetik_pro

package webui

import "io/fs"

func homeAssets() []fs.FS { return nil }
