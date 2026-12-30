// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// mockReplica records the changes it is handed and returns a scripted error.
type mockReplica struct {
	err     error
	changes []userreplica.Change
}

func (m *mockReplica) Apply(_ context.Context, change userreplica.Change) error {
	m.changes = append(m.changes, change)
	return m.err
}

// partialReplica rejects a record that may omit fields, as the applier does when
// the stored user has more. A set reason is returned instead of ErrPartialRecord.
type partialReplica struct {
	mockReplica
	deadlines int
	reason    error
}

func (p *partialReplica) Apply(ctx context.Context, change userreplica.Change) error {
	if _, ok := ctx.Deadline(); ok {
		p.deadlines++
	}
	_ = p.mockReplica.Apply(ctx, change)
	if change.MayOmitFields {
		if p.reason != nil {
			return p.reason
		}
		return userreplica.ErrPartialRecord
	}
	return p.err
}

// mockUserRecords returns a scripted full record or error.
type mockUserRecords struct {
	record string
	err    error
	read   []string
}

func (m *mockUserRecords) ReadUserRecord(_ context.Context, userID string) (json.RawMessage, error) {
	m.read = append(m.read, userID)
	return json.RawMessage(m.record), m.err
}

// blockedReplica answers no write before its context ends.
type blockedReplica struct{}

func (blockedReplica) Apply(ctx context.Context, _ userreplica.Change) error {
	<-ctx.Done()
	return ctx.Err()
}

// replicaEvent builds a stream message of the given type around a user record.
func replicaEvent(eventType, record string) auth0.EventMessage {
	return auth0.EventMessage{
		Offset: "o1",
		Type:   eventType,
		Data: []byte(`{"event":{"id":"evt_1","type":"` + eventType + `","time":"2026-08-26T00:00:00Z",` +
			`"data":{"object":` + record + `}}}`),
	}
}

func newReplicaConsumer(t *testing.T, replica Replica, offsets OffsetStore, options ...ConsumerOption) *Consumer {
	t.Helper()
	consumer, err := NewConsumer(append([]ConsumerOption{
		WithEventsClient(&mockEventsClient{}),
		WithOffsetStore(offsets),
		WithReplica(replica),
	}, options...)...)
	require.NoError(t, err)
	return consumer
}

func TestConsumerReplica(t *testing.T) {
	ctx := context.Background()
	const record = `{"user_id":"auth0|1","username":"psmith"}`

	t.Run("a replica subscribes the consumer to deletions", func(t *testing.T) {
		consumer := newReplicaConsumer(t, &mockReplica{}, &mockOffsetStore{})
		assert.Equal(t, []string{EventTypeUserCreated, EventTypeUserUpdated, EventTypeUserDeleted}, consumer.eventTypes)
	})

	t.Run("events reach the replica with their kind, record and time", func(t *testing.T) {
		replica, offsets := &mockReplica{}, &mockOffsetStore{}
		consumer := newReplicaConsumer(t, replica, offsets)

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)))
		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserDeleted, record)))

		at := time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC)
		assert.Equal(t, []userreplica.Change{
			{Kind: userreplica.KindUpsert, Record: json.RawMessage(record), EventTime: at},
			{Kind: userreplica.KindDelete, Record: json.RawMessage(record), EventTime: at},
		}, replica.changes)
		assert.Equal(t, []string{"o1", "o1"}, offsets.saves)
	})

	t.Run("a deletion is not provisioned", func(t *testing.T) {
		provisioner := &mockProvisioner{}
		consumer := newReplicaConsumer(t, &mockReplica{}, &mockOffsetStore{}, WithProvisioner(provisioner))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserDeleted, record)))
		assert.Zero(t, provisioner.calls)
	})

	t.Run("a record provisioning cannot decode still reaches the replica", func(t *testing.T) {
		replica, offsets, provisioner := &mockReplica{}, &mockOffsetStore{}, &mockProvisioner{}
		consumer := newReplicaConsumer(t, replica, offsets, WithProvisioner(provisioner))

		err := consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, `{"user_id":"auth0|1","app_metadata":{"cdp_uuid":42}}`))

		require.NoError(t, err)
		assert.Len(t, replica.changes, 1)
		assert.Zero(t, provisioner.calls)
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("an invalid record is skipped and the offset advances", func(t *testing.T) {
		replica, offsets := &mockReplica{err: errs.NewValidation("user record is not valid")}, &mockOffsetStore{}
		consumer := newReplicaConsumer(t, replica, offsets)

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserDeleted, record)))
		assert.Len(t, replica.changes, 1)
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("an event that keeps failing is dropped after the ceiling", func(t *testing.T) {
		replica, offsets := &mockReplica{err: errors.New("violates check constraint")}, &mockOffsetStore{}
		consumer := newReplicaConsumer(t, replica, offsets)
		event := replicaEvent(EventTypeUserDeleted, record)

		for range maxEventAttempts - 1 {
			require.Error(t, consumer.handle(ctx, event))
		}
		assert.Empty(t, offsets.saves)

		require.NoError(t, consumer.handle(ctx, event))
		assert.Len(t, replica.changes, maxEventAttempts)
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("an event that fails in the replica and in provisioning is moved past", func(t *testing.T) {
		replica, offsets := &mockReplica{err: errors.New("violates check constraint")}, &mockOffsetStore{}
		provisioner := &mockProvisioner{err: errors.New("CDP unavailable")}
		consumer := newReplicaConsumer(t, replica, offsets, WithProvisioner(provisioner))
		event := replicaEvent(EventTypeUserUpdated, `{"user_id":"auth0|1","username":"psmith","email":"p@example.com","email_verified":true}`)

		// The delivery on which the replica gives up is provisioning's first.
		for range 2*maxEventAttempts - 2 {
			require.Error(t, consumer.handle(ctx, event))
		}
		assert.Empty(t, offsets.saves)

		require.NoError(t, consumer.handle(ctx, event))
		assert.Equal(t, maxEventAttempts, provisioner.calls)
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	const full = `{"user_id":"auth0|1","username":"psmith","email":"p@example.com"}`

	t.Run("a partial event is replaced by the full user", func(t *testing.T) {
		replica, offsets, users := &partialReplica{}, &mockOffsetStore{}, &mockUserRecords{record: full}
		consumer := newReplicaConsumer(t, replica, offsets, WithUserRecordReader(users))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)))

		at := time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC)
		assert.Equal(t, []userreplica.Change{
			{Kind: userreplica.KindUpsert, Record: json.RawMessage(record), EventTime: at, MayOmitFields: true},
			{Kind: userreplica.KindUpsert, Record: json.RawMessage(full), EventTime: at},
		}, replica.changes)
		assert.Equal(t, []string{"auth0|1"}, users.read)
		assert.Equal(t, 2, replica.deadlines, "both writes must be bounded")
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("an event that cannot be ordered is replaced by the full user", func(t *testing.T) {
		replica, users := &partialReplica{reason: userreplica.ErrAmbiguousOrder}, &mockUserRecords{record: full}
		consumer := newReplicaConsumer(t, replica, &mockOffsetStore{}, WithUserRecordReader(users))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)))
		assert.Equal(t, []string{"auth0|1"}, users.read)
		require.Len(t, replica.changes, 2)
		assert.JSONEq(t, full, string(replica.changes[1].Record))
	})

	t.Run("a complete event reads nothing from Auth0", func(t *testing.T) {
		users := &mockUserRecords{record: full}
		consumer := newReplicaConsumer(t, &mockReplica{}, &mockOffsetStore{}, WithUserRecordReader(users))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)))
		assert.Empty(t, users.read)
	})

	t.Run("a deletion is never completed from Auth0", func(t *testing.T) {
		replica, users := &partialReplica{}, &mockUserRecords{record: full}
		consumer := newReplicaConsumer(t, replica, &mockOffsetStore{}, WithUserRecordReader(users))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserDeleted, record)))
		assert.Empty(t, users.read)
		assert.Len(t, replica.changes, 1)
	})

	t.Run("a partial event for a user Auth0 no longer has is skipped", func(t *testing.T) {
		replica, offsets := &partialReplica{}, &mockOffsetStore{}
		consumer := newReplicaConsumer(t, replica, offsets, WithUserRecordReader(&mockUserRecords{err: errs.NewNotFound("user not found")}))

		require.NoError(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)))
		assert.Len(t, replica.changes, 1)
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("a rate limit while reading the full user uses up no attempt", func(t *testing.T) {
		offsets := &mockOffsetStore{}
		users := &mockUserRecords{record: full, err: errs.NewRateLimited("limited", time.Second)}
		consumer := newReplicaConsumer(t, &partialReplica{}, offsets, WithUserRecordReader(users))
		event := replicaEvent(EventTypeUserUpdated, record)

		for range maxEventAttempts * 3 {
			_, limited := rateLimit(consumer.handle(ctx, event))
			require.True(t, limited, "Run must see the rate limit to honour its wait")
		}
		assert.Empty(t, offsets.saves)

		users.err = nil
		require.NoError(t, consumer.handle(ctx, event))
		assert.Equal(t, []string{"o1"}, offsets.saves)
	})

	t.Run("an event outlasts an Auth0 outage while reading the full user", func(t *testing.T) {
		replica, offsets := &partialReplica{}, &mockOffsetStore{}
		users := &mockUserRecords{record: full, err: errs.NewServiceUnavailable("Auth0 could not serve the user")}
		consumer := newReplicaConsumer(t, replica, offsets, WithUserRecordReader(users))
		event := replicaEvent(EventTypeUserUpdated, record)

		for range maxEventAttempts * 3 {
			require.Error(t, consumer.handle(ctx, event))
		}
		assert.Empty(t, offsets.saves, "the event must not be dropped while Auth0 is down")
		for _, change := range replica.changes {
			assert.True(t, change.MayOmitFields, "the partial record must never be applied as complete")
		}

		users.err = nil
		require.NoError(t, consumer.handle(ctx, event))
		assert.Equal(t, []string{"o1"}, offsets.saves)
		assert.JSONEq(t, full, string(replica.changes[len(replica.changes)-1].Record))
	})

	t.Run("an event whose full user cannot be read is dropped after the ceiling", func(t *testing.T) {
		replica, offsets := &partialReplica{}, &mockOffsetStore{}
		users := &mockUserRecords{err: errs.NewUnexpected("failed to read user", errors.New("status code: 400"))}
		consumer := newReplicaConsumer(t, replica, offsets, WithUserRecordReader(users))
		event := replicaEvent(EventTypeUserUpdated, record)

		for range maxEventAttempts - 1 {
			require.Error(t, consumer.handle(ctx, event))
		}
		assert.Empty(t, offsets.saves)
		require.NoError(t, consumer.handle(ctx, event))
		assert.Equal(t, []string{"o1"}, offsets.saves)
		for _, change := range replica.changes {
			assert.True(t, change.MayOmitFields, "the partial record must never be applied as complete")
		}
	})

	t.Run("a write that does not finish is ended and retried", func(t *testing.T) {
		offsets := &mockOffsetStore{}
		consumer := newReplicaConsumer(t, blockedReplica{}, offsets)
		assert.Equal(t, replicaApplyTimeout, consumer.applyTimeout)
		consumer.applyTimeout = time.Millisecond

		for range maxEventAttempts + 1 {
			require.ErrorIs(t, consumer.handle(ctx, replicaEvent(EventTypeUserUpdated, record)), context.DeadlineExceeded)
		}
		assert.Empty(t, offsets.saves, "a slow database must not cost the event an attempt")
	})

	// Delivery is at-least-once, so a reconnect can replay the event that was
	// just given up on ahead of the one now failing.
	for name, consumer := range map[string]func(OffsetStore) *Consumer{
		"the replica": func(offsets OffsetStore) *Consumer {
			return newReplicaConsumer(t, &mockReplica{err: errors.New("violates check constraint")}, offsets)
		},
		"provisioning": func(offsets OffsetStore) *Consumer {
			return newReplicaConsumer(t, &mockReplica{}, offsets, WithProvisioner(&mockProvisioner{err: errors.New("CDP unavailable")}))
		},
	} {
		t.Run("two bad events in a row are both moved past by "+name, func(t *testing.T) {
			offsets := &mockOffsetStore{}
			consumer := consumer(offsets)
			first, second := userEvent("o1", "auth0|1"), userEvent("o2", "auth0|2")

			for range maxEventAttempts - 1 {
				require.Error(t, consumer.handle(ctx, first))
			}
			require.NoError(t, consumer.handle(ctx, first))

			for range maxEventAttempts - 1 {
				require.Error(t, consumer.handle(ctx, second))
				require.NoError(t, consumer.handle(ctx, first), "an event already given up on must not block again")
			}
			require.NoError(t, consumer.handle(ctx, second))
			assert.Equal(t, "o2", offsets.saves[len(offsets.saves)-1])
		})
	}

	for _, eventType := range []string{EventTypeUserDeleted, EventTypeUserUpdated} {
		t.Run(eventType+" outlasts a database outage", func(t *testing.T) {
			replica, offsets := &mockReplica{err: io.ErrUnexpectedEOF}, &mockOffsetStore{}
			consumer := newReplicaConsumer(t, replica, offsets)
			event := replicaEvent(eventType, record)

			for range maxEventAttempts * 3 {
				require.Error(t, consumer.handle(ctx, event))
			}
			assert.Empty(t, offsets.saves, "the event must not be dropped while the database is down")

			replica.err = nil
			require.NoError(t, consumer.handle(ctx, event))
			assert.Equal(t, []string{"o1"}, offsets.saves)
		})
	}
}
