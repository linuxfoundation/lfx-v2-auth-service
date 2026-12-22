// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
)

// replicaReadyTimeout bounds the readiness ping of the database.
const replicaReadyTimeout = 2 * time.Second

// activeReplica is the replica the service runs with, nil when none is
// configured or it has not started yet. It is atomic because the health server
// is already answering readiness checks while startup sets it.
var activeReplica atomic.Pointer[userReplica]

// errReplicaNotStarted reports a configured database that startup has not
// connected and migrated yet.
var errReplicaNotStarted = errors.New("the user replica has not started")

// userReplica is the user replica and its outbox relay, which exist only when
// a database is configured.
type userReplica struct {
	pool    *pgxpool.Pool
	applier *userreplica.Applier
}

// newUserReplica connects to the configured database and applies its
// migrations. It returns nil without an error when no database is configured,
// so the service runs without a replica. A configured database that cannot be
// reached or migrated is an error: starting without it would let the service
// consume Auth0 events that the replica never records.
func newUserReplica(ctx context.Context, opts ...userreplica.ApplierOption) (*userReplica, error) {
	dsn, err := postgres.DSNFromEnv()
	if err != nil {
		if errors.Is(err, postgres.ErrNotConfigured) {
			slog.InfoContext(ctx, "no database configured, the user replica is disabled")
			return nil, nil
		}
		return nil, fmt.Errorf("invalid database configuration: %w", err)
	}

	if err := postgres.Migrate(dsn); err != nil {
		return nil, fmt.Errorf("database migration failed: %w", err)
	}
	pool, err := postgres.NewPool(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("could not connect to the database: %w", err)
	}

	return &userReplica{pool: pool, applier: userreplica.NewApplier(pool, opts...)}, nil
}

// replicaReady reports whether the user replica can serve. A configured
// database is not ready until its replica has started; without one there is
// nothing to wait for.
func replicaReady(ctx context.Context) error {
	if replica := activeReplica.Load(); replica != nil {
		return replica.ready(ctx)
	}
	if _, err := postgres.DSNFromEnv(); errors.Is(err, postgres.ErrNotConfigured) {
		return nil
	}
	return errReplicaNotStarted
}

// ready reports whether the database answers.
func (r *userReplica) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, replicaReadyTimeout)
	defer cancel()
	return r.pool.Ping(ctx)
}

// eventsReplica returns the replica the Auth0 events consumer feeds, nil when it
// feeds none. Only the Auth0 repository serves the users the stream reports: the
// Authelia replica is mirrored directly, and a mock service must not record or
// announce the users of a real tenant.
func eventsReplica(userRepoType string, replica *userReplica) *userReplica {
	if userRepoType != constants.UserRepositoryTypeAuth0 {
		return nil
	}
	return replica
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
