package screenwatch

import "database/sql"

// QueryHolders reads the allowed screen-capture clients from a TCC
// database: auth_value 2 (allowed) on current systems, allowed = 1 before
// macOS 11.
func QueryHolders(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`select client from access where service = 'kTCCServiceScreenCapture' and auth_value = 2`)
	if err != nil {
		rows, err = db.Query(`select client from access where service = 'kTCCServiceScreenCapture' and allowed = 1`)
		if err != nil {
			return nil, err
		}
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil && c != "" {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}
