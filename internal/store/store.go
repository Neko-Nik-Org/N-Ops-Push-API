// Package store keeps device registrations in Postgres through database/sql.
// The driver is registered in main (github.com/jackc/pgx/v5/stdlib).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

const schema = `
CREATE TABLE IF NOT EXISTS devices (
	device_identifier TEXT PRIMARY KEY,
	signer_public_key TEXT   NOT NULL,
	provider          TEXT   NOT NULL,
	push_token        TEXT   NOT NULL,
	push_token_hash   TEXT   NOT NULL,
	apns_environment  TEXT   NOT NULL DEFAULT '',
	created_at        BIGINT NOT NULL,
	updated_at        BIGINT NOT NULL
);`

// Postgres implements gateway.Store.
type Postgres struct {
	db *sql.DB
}

// Open connects to Postgres with the given driver ("pgx") and DSN, and
// creates the table if it doesn't exist yet.
func Open(ctx context.Context, driver, dsn string) (*Postgres, error) {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	// The gateway is small; a handful of connections is plenty and keeps a
	// misbehaving caller from exhausting Postgres' own connection limit.
	db.SetMaxOpenConns(10)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: create schema: %w", err)
	}
	return &Postgres{db: db}, nil
}

// Close releases the database connections.
func (s *Postgres) Close() error { return s.db.Close() }

// Upsert inserts a device or refreshes its token fields. The WHERE clause
// makes the key-pinning check and the write one atomic statement: if the row
// exists with another signer key, nothing changes and ErrKeyMismatch is returned.
func (s *Postgres) Upsert(ctx context.Context, d gateway.Device) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO devices (device_identifier, signer_public_key, provider, push_token,
		                     push_token_hash, apns_environment, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (device_identifier) DO UPDATE SET
			provider         = excluded.provider,
			push_token       = excluded.push_token,
			push_token_hash  = excluded.push_token_hash,
			apns_environment = excluded.apns_environment,
			updated_at       = excluded.updated_at
		WHERE devices.signer_public_key = excluded.signer_public_key`,
		d.Identifier, d.SignerKeyPEM, d.Provider, d.PushToken, d.PushTokenHash,
		d.APNsEnvironment, d.CreatedAt.Unix(), d.UpdatedAt.Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return gateway.ErrKeyMismatch
	}
	return nil
}

// Get returns the device or gateway.ErrNotFound.
func (s *Postgres) Get(ctx context.Context, identifier string) (gateway.Device, error) {
	var d gateway.Device
	var created, updated int64
	err := s.db.QueryRowContext(ctx, `
		SELECT device_identifier, signer_public_key, provider, push_token,
		       push_token_hash, apns_environment, created_at, updated_at
		FROM devices WHERE device_identifier = $1`, identifier).
		Scan(&d.Identifier, &d.SignerKeyPEM, &d.Provider, &d.PushToken,
			&d.PushTokenHash, &d.APNsEnvironment, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return d, gateway.ErrNotFound
	}
	d.CreatedAt, d.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return d, err
}

// Delete removes the device; a missing device is not an error.
func (s *Postgres) Delete(ctx context.Context, identifier string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE device_identifier = $1`, identifier)
	return err
}

// Count returns the number of stored devices (used by /health).
func (s *Postgres) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&n)
	return n, err
}
