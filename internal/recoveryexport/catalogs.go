package recoveryexport

import (
	"context"
	"database/sql"
	"errors"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// VerifyRecoveryCatalogs checks retained import metadata and password bindings.
// The complete installation validator also calls VerifyRecoveryFiles; neither
// component alone establishes recoverability. The caller fences all writers.
func (r *Reader) VerifyRecoveryCatalogs(ctx context.Context, limits sqlite.RecoveryCatalogLimits) (report sqlite.RecoveryCatalogReport, err error) {
	defer func() {
		if err != nil {
			report = sqlite.RecoveryCatalogReport{}
			err = errors.Join(errors.New("cannot validate retained recovery catalogs"), ctx.Err())
		}
	}()
	if err = checkSidecars(r.dir); err != nil {
		return report, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	report, err = sqlite.VerifyRecoveryCatalogs(ctx, tx, r.box, limits)
	if err != nil {
		return report, err
	}
	err = tx.Commit()
	return report, err
}
