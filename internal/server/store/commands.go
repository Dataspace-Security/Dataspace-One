package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrCommandNotFound is returned by CompleteCommand for an id that does not
// resolve to a pending command owned by the given device -- an unknown id,
// someone else's command, or a double answer.
var ErrCommandNotFound = errors.New("store: command not found, not this device's, or already answered")

// Command is one pending or completed operator command.
type Command struct {
	ID        uuid.UUID       `json:"id"`
	DeviceID  uuid.UUID       `json:"device_id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
	CreatedBy *uuid.UUID      `json:"created_by,omitempty"`

	CompletedAt *time.Time      `json:"completed_at,omitempty"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       string          `json:"error,omitempty"`
}

// CreateCommand queues one command for a device. The row exists whether or
// not the device is currently online -- the agent's long-poll is what turns
// "queued" into "answered", not this call.
func (db *DB) CreateCommand(ctx context.Context, tenantID, deviceID uuid.UUID,
	kind string, payload json.RawMessage, createdBy *uuid.UUID) (Command, error) {

	cmd := Command{
		ID: NewID(), DeviceID: deviceID, Kind: kind, Payload: payload,
		CreatedAt: time.Now().UTC(), CreatedBy: createdBy,
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_commands (id, tenant_id, device_id, kind, payload, created_by)
			values ($1, $2, $3, $4, $5, $6)`,
			cmd.ID, tenantID, deviceID, kind, []byte(payload), createdBy)
		return err
	})
	if err != nil {
		return Command{}, fmt.Errorf("store: create command: %w", err)
	}
	return cmd, nil
}

// PendingCommands returns commands for one device created after `since`,
// oldest first -- what the agent's long-poll answers with.
func (db *DB) PendingCommands(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) ([]Command, error) {
	var out []Command
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, device_id, kind, payload, created_at, created_by
			from device_commands
			where tenant_id = $1 and device_id = $2
			  and completed_at is null and created_at > $3
			order by created_at`, tenantID, deviceID, since)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var c Command
			if err := rows.Scan(&c.ID, &c.DeviceID, &c.Kind, &c.Payload, &c.CreatedAt, &c.CreatedBy); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: pending commands: %w", err)
	}
	return out, nil
}

// CompleteCommand records a device's answer. Exactly one of result and
// errMsg is ever non-empty -- the caller's job, not this call's, since the
// two describe genuinely different outcomes (an answer, or the device
// explaining why it has none) and collapsing them into one nullable column
// would lose which.
//
// Scoped to (tenant, device, id): a device answering a command id that was
// not its own affects nothing, the same protection retirement gives the
// discovery and software-inventory endpoints against a forged device id.
func (db *DB) CompleteCommand(ctx context.Context, tenantID, deviceID, commandID uuid.UUID,
	result json.RawMessage, errMsg string) error {

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var resultArg any
		if len(result) > 0 {
			resultArg = []byte(result)
		}
		var errArg any
		if errMsg != "" {
			errArg = errMsg
		}
		tag, err := tx.Exec(ctx, `
			update device_commands
			set completed_at = now(), result = $4, error = $5
			where tenant_id = $1 and device_id = $2 and id = $3 and completed_at is null`,
			tenantID, deviceID, commandID, resultArg, errArg)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrCommandNotFound
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrCommandNotFound) {
		return fmt.Errorf("store: complete command: %w", err)
	}
	return err
}

// QueuedCommandTarget is one (tenant, device) pair that got a new command --
// what the cross-replica poller wakes local waiters with.
type QueuedCommandTarget struct {
	TenantID uuid.UUID
	DeviceID uuid.UUID
}

// CommandsQueuedSince lists distinct devices that received a new command
// after `since`, across every tenant -- so a command created on one replica
// wakes an agent long-polling a different one. Bypasses RLS by construction,
// the same reason BundleHeadsSince does: this is a fan-out signal, not tenant
// data, and it names no more than which device got something.
func (db *DB) CommandsQueuedSince(ctx context.Context, since time.Time) ([]QueuedCommandTarget, error) {
	var out []QueuedCommandTarget
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct tenant_id, device_id
			from device_commands
			where created_at > $1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var t QueuedCommandTarget
			if err := rows.Scan(&t.TenantID, &t.DeviceID); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: commands queued since: %w", err)
	}
	return out, nil
}

// CommandsCompletedSince lists ids of commands answered after `since`, across
// every tenant -- the same cross-replica fan-out, for the console side
// waiting on a specific command's result.
func (db *DB) CommandsCompletedSince(ctx context.Context, since time.Time) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from device_commands where completed_at > $1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: commands completed since: %w", err)
	}
	return out, nil
}

// GetCommand reads one command by id, for the console side waiting on its
// result.
func (db *DB) GetCommand(ctx context.Context, tenantID, commandID uuid.UUID) (Command, error) {
	var c Command
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, device_id, kind, payload, created_at, created_by,
			       completed_at, result, coalesce(error, '')
			from device_commands
			where tenant_id = $1 and id = $2`, tenantID, commandID).
			Scan(&c.ID, &c.DeviceID, &c.Kind, &c.Payload, &c.CreatedAt, &c.CreatedBy,
				&c.CompletedAt, &c.Result, &c.Error)
	})
	if err != nil {
		return Command{}, fmt.Errorf("store: get command: %w", err)
	}
	return c, nil
}
