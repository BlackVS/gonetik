package webui

import (
	"github.com/BlackVS/gonetik/internal/config"
)

type notificationData struct {
	UnknownFields         int
	Suspensions           []string
	Settings              config.Notifications
	Revision              int64
	Host, Port            string
	HasPassword, HasToken bool
	HelloDefault          string
}
