package sqlite

import (
	"database/sql/driver"

	"github.com/BlackVS/gonetik/internal/rosver"
	sqliteDriver "modernc.org/sqlite"
)

// Apply the same comparison as the device UI before COUNT and LIMIT/OFFSET.
// No derived flag or schema update is needed when inventory changes independently
// of an update check. Only the requested page of device records leaves SQLite.
const deviceUpdateEligible = "update_available = 1 AND gonetik_ros_newer(os_version, latest_version) = 1"

func init() {
	// Registration precedes every connection opened by this package, including
	// connections reopened by database/sql. This function is not used in schema.
	sqliteDriver.MustRegisterDeterministicScalarFunction("gonetik_ros_newer", 2,
		func(_ *sqliteDriver.FunctionContext, args []driver.Value) (driver.Value, error) {
			installed, _ := args[0].(string)
			offered, _ := args[1].(string)
			if rosver.Newer(installed, offered) {
				return int64(1), nil
			}
			return int64(0), nil
		})
}
