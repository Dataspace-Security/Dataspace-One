package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeploymentKey records which key encryption key sealed this database. See the
// header of 0020_deployment_key.sql.
type DeploymentKey struct {
	Canary        []byte
	Fingerprint   []byte
	EstablishedAt time.Time
	ReplacedAt    *time.Time
}

// ErrNoDeploymentKey means nothing has been sealed here yet.
var ErrNoDeploymentKey = errors.New("store: no deployment key recorded")

// DeploymentKeyRecord reads the single row, or ErrNoDeploymentKey.
//
// System-scoped: this runs at startup, before any request and before any tenant
// is bound.
func (db *DB) DeploymentKeyRecord(ctx context.Context) (DeploymentKey, error) {
	var k DeploymentKey
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select canary, fingerprint, established_at, replaced_at
			from deployment_key where id = 1`,
		).Scan(&k.Canary, &k.Fingerprint, &k.EstablishedAt, &k.ReplacedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DeploymentKey{}, ErrNoDeploymentKey
	}
	if err != nil {
		return DeploymentKey{}, fmt.Errorf("store: read deployment key: %w", err)
	}
	return k, nil
}

// EstablishDeploymentKey records the key for a database that has none.
//
// Insert-if-absent rather than upsert, and it reports whether it won. Two
// replicas starting together on a fresh database both find no row and both try;
// the primary key settles it, and the loser re-reads and verifies against the
// row that won. Overwriting here instead would let a replica holding the wrong
// key silently claim a database the right one had just established.
func (db *DB) EstablishDeploymentKey(ctx context.Context, canary, fingerprint []byte) (established bool, err error) {
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into deployment_key (id, canary, fingerprint)
			values (1, $1, $2)
			on conflict (id) do nothing`, canary, fingerprint)
		if err != nil {
			return err
		}
		established = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: establish deployment key: %w", err)
	}
	return established, nil
}

// ReplaceDeploymentKey overwrites the record after an operator has explicitly
// accepted that everything sealed under the previous key is unrecoverable.
//
// replaced_at is stamped and never cleared, so "why can nothing decrypt" has an
// answer long after the person who ran it has forgotten.
func (db *DB) ReplaceDeploymentKey(ctx context.Context, canary, fingerprint []byte) error {
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into deployment_key (id, canary, fingerprint, replaced_at)
			values (1, $1, $2, now())
			on conflict (id) do update
			set canary = excluded.canary,
			    fingerprint = excluded.fingerprint,
			    replaced_at = now()`, canary, fingerprint)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: replace deployment key: %w", err)
	}
	return nil
}
