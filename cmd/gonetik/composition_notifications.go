package main

import (
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/notify"
)

func notificationAdapters() notify.Registry { return edition.Current().Notifications }
