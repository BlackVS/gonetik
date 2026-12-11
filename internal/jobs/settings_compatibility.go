package jobs

import (
	"context"
	"errors"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

func (e *Engine) NotificationUnknownFields(ctx context.Context) (int, error) {
	revision, sealed, err := e.Store.NotificationSettings(ctx)
	if err != nil || revision == 0 {
		return 0, err
	}
	if e.Box == nil {
		return 0, errors.New("notification encryption is unavailable")
	}
	body, err := e.Box.Open(sealed, secret.NotificationSettingsAAD())
	if err != nil {
		return 0, errors.New("could not decrypt notification settings")
	}
	return storageformat.UnknownSettingsFields(body, config.Notifications{})
}

func (e *Engine) S3UnknownFields(ctx context.Context, id int64) (int, error) {
	row, err := e.Store.S3Destination(ctx, id)
	if err != nil {
		return 0, err
	}
	if e.Box == nil {
		return 0, errors.New("destination encryption is unavailable")
	}
	body, err := e.Box.Open(row.Sealed, S3DestinationAAD(id))
	if err != nil {
		return 0, errors.New("could not decrypt destination settings")
	}
	return storageformat.UnknownSettingsFields(body, S3DestinationSettings{})
}
