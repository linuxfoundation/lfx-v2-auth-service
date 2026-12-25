// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

// Package postgres provides the connection pool and schema migrations for the
// user replica and identity event outbox database.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"

	"github.com/golang-migrate/migrate/v4"
	// The pgx5 driver registers the "pgx5" database scheme.
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres/migrations"
)

// Environment variables that configure the connection. The database URL, when
// set, takes precedence over the individual PG* values.
const (
	EnvDatabaseURL = "DATABASE_URL"
	EnvHost        = "PGHOST"
	EnvPort        = "PGPORT"
	EnvUser        = "PGUSER"
	EnvPassword    = "PGPASSWORD"
	EnvDatabase    = "PGDATABASE"
	EnvSSLMode     = "PGSSLMODE"
)

// ErrNotConfigured reports that no database connection is configured.
var ErrNotConfigured = errors.New("no database configured")

// DSNFromEnv builds a connection URL from the environment. The password is
// composed here, in-process, so it never appears in the pod spec.
func DSNFromEnv() (string, error) {
	if dsn := os.Getenv(EnvDatabaseURL); dsn != "" {
		return dsn, nil
	}
	host := os.Getenv(EnvHost)
	if host == "" {
		return "", ErrNotConfigured
	}
	port := os.Getenv(EnvPort)
	if port == "" {
		port = "5432"
	}
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(os.Getenv(EnvUser), os.Getenv(EnvPassword)),
		Host:   net.JoinHostPort(host, port),
		Path:   "/" + os.Getenv(EnvDatabase),
	}
	if mode := os.Getenv(EnvSSLMode); mode != "" {
		u.RawQuery = url.Values{"sslmode": []string{mode}}.Encode()
	}
	return u.String(), nil
}

// connectError adds msg to the cause of a failed connection, which names the
// host, user and database but never the password. A connection string that does
// not parse is reported without its cause, because pgx quotes the string there.
func connectError(msg string, err error) error {
	var parseErr *pgconn.ParseConfigError
	if errors.As(err, &parseErr) {
		return fmt.Errorf("%s: invalid database configuration", msg)
	}
	return fmt.Errorf("%s: %w", msg, err)
}

// NewPool opens a connection pool and verifies connectivity. Errors never
// include the DSN.
func NewPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("parse database config: invalid database URL")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, connectError("open database pool", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, connectError("ping database", err)
	}
	return pool, nil
}

// Migrate applies all pending embedded migrations. It is safe to call on every
// startup and across replicas, because golang-migrate serializes runs with an
// advisory lock.
func Migrate(dsn string) error {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("open migration source: %w", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return errors.New("parse database URL for migration: invalid database URL")
	}
	u.Scheme = "pgx5"
	m, err := migrate.NewWithSourceInstance("iofs", src, u.String())
	if err != nil {
		return connectError("initialize migrator", err)
	}
	defer func() { _, _ = m.Close() }()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}
