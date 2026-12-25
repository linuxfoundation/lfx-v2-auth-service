// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres/sqlcgen"
)

const (
	defaultRelayBatch    = 100
	defaultRelayInterval = time.Second
	maintenanceInterval  = time.Hour

	// relayPassTimeout limits one pass over the outbox, and one maintenance
	// pass. A pass that stalls on the database would otherwise hold the relay
	// lock and keep every pod from publishing.
	relayPassTimeout = 30 * time.Second
	// relayPublishTimeout is the part of a pass in which events are published.
	// The rest is left to commit the ones that were acknowledged.
	relayPublishTimeout = 20 * time.Second

	// publishedRetention is how long a sent outbox row is kept after it was
	// published. It matches the stream's retention, so a row outlives the
	// window in which a re-publish could still matter.
	publishedRetention = 7 * 24 * time.Hour
)

// Publisher publishes an event to the identity_events stream and returns once
// the stream has acknowledged it.
type Publisher interface {
	PublishJetStream(ctx context.Context, subject, msgID string, data []byte) error
}

// Relay publishes outbox rows to the identity_events stream.
//
// Rows are published in the order they were written, and a failed publish
// stops the batch so a later row never overtakes an earlier one. A row is
// marked sent only after the stream acknowledges it; a crash between the two
// republishes it with the same Nats-Msg-Id, which the stream deduplicates.
// A database-level lock keeps a single relay publishing at a time across
// replicas, which is what preserves the order.
type Relay struct {
	db        DB
	publisher Publisher
	batch     int32
	interval  time.Duration
	now       func() time.Time

	passTimeout    time.Duration
	publishTimeout time.Duration
}

// NewRelay creates a Relay.
func NewRelay(db DB, publisher Publisher) *Relay {
	return &Relay{
		db:        db,
		publisher: publisher,
		batch:     defaultRelayBatch,
		interval:  defaultRelayInterval,
		now:       time.Now,

		passTimeout:    relayPassTimeout,
		publishTimeout: relayPublishTimeout,
	}
}

// Run publishes until ctx is cancelled. It also purges expired tombstones and
// old sent rows on a slow schedule.
func (r *Relay) Run(ctx context.Context) {
	lastMaintenance := time.Time{}
	for ctx.Err() == nil {
		sent, err := r.drain(ctx)
		if err != nil {
			slog.ErrorContext(ctx, "publishing identity events failed", "error", err)
		}

		if r.now().Sub(lastMaintenance) >= maintenanceInterval {
			if err := r.maintain(ctx); err != nil {
				slog.ErrorContext(ctx, "user replica maintenance failed", "error", err)
			} else {
				lastMaintenance = r.now()
			}
		}

		// A full batch means more is waiting.
		if err == nil && sent >= int(r.batch) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.interval):
		}
	}
}

// drain publishes one batch. When the pass runs out of time, the rollback fails
// and pgx closes the connection, which releases the relay lock.
func (r *Relay) drain(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, r.passTimeout)
	defer cancel()
	publishCtx, cancelPublish := context.WithTimeout(ctx, r.publishTimeout)
	defer cancelPublish()

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin relay transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	queries := sqlcgen.New(tx)
	locked, err := queries.TryLockOutboxRelay(ctx)
	if err != nil {
		return 0, fmt.Errorf("lock the outbox relay: %w", err)
	}
	if !locked {
		return 0, nil
	}

	rows, err := queries.ListPendingOutboxEvents(ctx, r.batch)
	if err != nil {
		return 0, fmt.Errorf("read pending identity events: %w", err)
	}

	sent := 0
	var publishErr error
	for _, row := range rows {
		id := uuid.UUID(row.ID.Bytes).String()
		if publishErr = r.publisher.PublishJetStream(publishCtx, row.Subject, id, row.Payload); publishErr != nil {
			publishErr = fmt.Errorf("publish identity event %s: %w", id, publishErr)
			break
		}
		if err := queries.MarkOutboxEventPublished(ctx, row.Seq); err != nil {
			return sent, fmt.Errorf("mark identity event sent: %w", err)
		}
		sent++
	}

	// Rows already acknowledged are committed even when a later one failed.
	if err := tx.Commit(ctx); err != nil {
		return sent, fmt.Errorf("commit relay transaction: %w", err)
	}
	return sent, publishErr
}

func (r *Relay) maintain(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, r.passTimeout)
	defer cancel()

	queries := sqlcgen.New(r.db)

	purged, err := queries.PurgeTombstones(ctx, pgtype.Timestamptz{Time: r.now().Add(-TombstoneRetention), Valid: true})
	if err != nil {
		return fmt.Errorf("purge tombstones: %w", err)
	}
	removed, err := queries.DeletePublishedOutboxEvents(ctx, pgtype.Timestamptz{Time: r.now().Add(-publishedRetention), Valid: true})
	if err != nil {
		return fmt.Errorf("delete sent identity events: %w", err)
	}
	if purged > 0 || removed > 0 {
		slog.InfoContext(ctx, "user replica maintenance completed",
			"tombstones_purged", purged,
			"sent_events_deleted", removed,
		)
	}
	return nil
}
