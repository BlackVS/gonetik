//go:build !gonetik_home && !gonetik_pro

package webui

import (
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"testing"
)

func seedEditionPages(t *testing.T, st *sqlite.Store) {}
