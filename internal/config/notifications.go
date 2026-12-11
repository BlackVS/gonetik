package config

import "github.com/BlackVS/gonetik/internal/notify"

// Notifications retains the historical configuration and sealed JSON shape.
// The compiled edition supplies delivery validation and sender construction.
type Notifications = notify.Settings
