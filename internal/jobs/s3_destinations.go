package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/BlackVS/gonetik/internal/capability"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type S3DestinationSettings = storageformat.Settings

func S3DestinationAAD(id int64) []byte { return storageformat.SettingsAAD(id) }

func (e *Engine) S3DestinationSettings(ctx context.Context, id int64) (sqlite.S3DestinationRow, S3DestinationSettings, error) {
	row, err := e.Store.S3Destination(ctx, id)
	var settings S3DestinationSettings
	if err != nil {
		return row, settings, err
	}
	if e.Box == nil {
		return row, settings, errors.New("destination encryption unavailable")
	}
	plain, err := e.Box.Open(row.Sealed, S3DestinationAAD(id))
	row.Sealed = nil
	if err != nil {
		return row, settings, errors.New("could not decrypt destination settings")
	}
	if json.Unmarshal(plain, &settings) != nil {
		return row, settings, errors.New("could not read destination settings")
	}
	return row, settings, settings.Validate()
}

func (e *Engine) SaveS3Destination(ctx context.Context, id, revision int64, name string, settings S3DestinationSettings, actor string) (int64, error) {
	if err := e.Capabilities.Require(capability.S3); err != nil {
		return 0, err
	}
	if e.Box == nil {
		return 0, errors.New("destination encryption unavailable")
	}
	if err := settings.Validate(); err != nil {
		return 0, err
	}
	var previous []byte
	if id != 0 {
		row, err := e.Store.S3Destination(ctx, id)
		if err != nil {
			return 0, err
		}
		previous, err = e.Box.Open(row.Sealed, S3DestinationAAD(id))
		if err != nil {
			return 0, errors.New("could not decrypt destination settings")
		}
	}
	body, err := storageformat.MergeSettingsJSON(previous, settings)
	if err != nil {
		return 0, err
	}
	return e.Store.SaveS3Destination(ctx, id, revision, name, actor, func(id int64) ([]byte, error) { return e.Box.Seal(body, S3DestinationAAD(id)) })
}

func rotateS3Destinations(ctx context.Context, st *sqlite.Store, oldBox, newBox *secret.Box) error {
	for offset := 0; ; offset += 100 {
		rows, _, err := st.S3Destinations(ctx, 100, offset)
		if err != nil {
			return err
		}
		for _, row := range rows {
			d, err := st.S3Destination(ctx, row.ID)
			if err != nil {
				return err
			}
			next, done, err := reseal(oldBox, newBox, d.Sealed, S3DestinationAAD(d.ID))
			if err != nil {
				return err
			}
			if !done {
				if err = st.ResealS3Destination(ctx, d.ID, d.Sealed, next); err != nil {
					return err
				}
			}
		}
		if len(rows) < 100 {
			return nil
		}
	}
}
