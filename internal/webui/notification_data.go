package webui

import (
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/notify"
)

type notificationData struct {
	Channels              []notify.ChannelSchema
	UnknownFields         int
	Suspensions           []string
	Settings              config.Notifications
	Revision              int64
	Host, Port            string
	HasPassword, HasToken bool
	HelloDefault          string
}
