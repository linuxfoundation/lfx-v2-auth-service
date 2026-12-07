// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
)

// userReplica is the user replica and its outbox relay, which exist only when
// a database is configured.
type userReplica struct {
	pool    *pgxpool.Pool
	applier *userreplica.Applier
}

// newUserReplica connects to the configured database and applies its
// migrations. It returns nil when no database is configured, so the service
// runs without a replica, and also when the database cannot be reached, which
// is logged: the replica must never take the request/reply subjects down.
func newUserReplica(ctx context.Context, opts ...userreplica.ApplierOption) *userReplica {
	dsn, err := postgres.DSNFromEnv()
	if err != nil {
		if errors.Is(err, postgres.ErrNotConfigured) {
			slog.InfoContext(ctx, "no database configured, the user replica is disabled")
		} else {
			slog.ErrorContext(ctx, "invalid database configuration, the user replica is disabled", "error", err)
		}
		return nil
	}

	if err := postgres.Migrate(dsn); err != nil {
		slog.ErrorContext(ctx, "database migration failed, the user replica is disabled", "error", err)
		return nil
	}
	pool, err := postgres.NewPool(ctx, dsn)
	if err != nil {
		slog.ErrorContext(ctx, "could not connect to the database, the user replica is disabled", "error", err)
		return nil
	}

	return &userReplica{pool: pool, applier: userreplica.NewApplier(pool, opts...)}
}

// startRelay publishes the outbox to the identity_events stream until ctx ends,
// then closes the pool.
func (r *userReplica) startRelay(ctx context.Context) {
	relay := userreplica.NewRelay(r.pool, getNATSClient())
	go func() {
		defer r.pool.Close()
		relay.Run(ctx)
	}()
}
