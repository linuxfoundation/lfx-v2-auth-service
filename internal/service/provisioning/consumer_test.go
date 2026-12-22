// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package provisioning

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// mockEventsClient replays a fixed set of messages, recording the options it
// was subscribed with so a test can assert where the stream resumed from.
//
// Consumer.Run drives Subscribe from its own goroutine while a test watches
// the recorded calls, so the recording is guarded.
type mockEventsClient struct {
	messages [][]auth0.EventMessage
	errs     []error

	// Used by every connection once the scripted scripts above run out, for
	// tests of a fault that does not go away by itself.
	alwaysMessages []auth0.EventMessage
	alwaysErr      error

	mu    sync.Mutex
	calls []auth0.SubscribeOptions
}

func (m *mockEventsClient) Subscribe(ctx context.Context, opts auth0.SubscribeOptions, handle func(context.Context, auth0.EventMessage) error) error {
	m.mu.Lock()
	call := len(m.calls)
	m.calls = append(m.calls, opts)
	m.mu.Unlock()

	deliver := m.alwaysMessages
	if call < len(m.messages) {
		deliver = m.messages[call]
	}
	for _, message := range deliver {
		if err := handle(ctx, message); err != nil {
			return err
		}
	}

	if call < len(m.errs) {
		return m.errs[call]
	}
	return m.alwaysErr
}

// subscribeCalls returns a snapshot of the options each connection used.
func (m *mockEventsClient) subscribeCalls() []auth0.SubscribeOptions {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

// stuckFrameEventsClient models a stream with a frame that fails every time it
// is reached. A connection from the replay window delivers the events in front
// of that frame and then fails on it; a connection from a stored offset —
// which can only be one just before the frame — fails at once.
type stuckFrameEventsClient struct {
	window  []auth0.EventMessage
	failure error

	// stopAfter cancels the run once this many connections have been made.
	stopAfter int
	cancel    context.CancelFunc

	mu    sync.Mutex
	calls []auth0.SubscribeOptions
}

func (m *stuckFrameEventsClient) Subscribe(ctx context.Context, opts auth0.SubscribeOptions, handle func(context.Context, auth0.EventMessage) error) error {
	m.mu.Lock()
	m.calls = append(m.calls, opts)
	if m.stopAfter > 0 && len(m.calls) >= m.stopAfter && m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()

	if opts.From == "" {
		for _, message := range m.window {
			if err := handle(ctx, message); err != nil {
				return err
			}
		}
	}
	return m.failure
}

func (m *stuckFrameEventsClient) subscribeCalls() []auth0.SubscribeOptions {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

// replays counts the connections that started from the replay window.
func (m *stuckFrameEventsClient) replays() int {
	count := 0
	for _, call := range m.subscribeCalls() {
		if call.From == "" {
			count++
		}
	}
	return count
}

// routedEventsClient answers each connection by where it resumed from, so a
// test can lay out a stream position by position. A route missing from the
// map fails at once with fallback.
type routedEventsClient struct {
	routes   map[string]eventsRoute
	fallback error

	// stopAfter cancels the run once this many connections have been made.
	stopAfter int
	cancel    context.CancelFunc

	mu    sync.Mutex
	calls []auth0.SubscribeOptions
}

type eventsRoute struct {
	messages []auth0.EventMessage
	err      error
}

func (m *routedEventsClient) Subscribe(ctx context.Context, opts auth0.SubscribeOptions, handle func(context.Context, auth0.EventMessage) error) error {
	m.mu.Lock()
	m.calls = append(m.calls, opts)
	if m.stopAfter > 0 && len(m.calls) >= m.stopAfter && m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()

	route, ok := m.routes[opts.From]
	if !ok {
		return m.fallback
	}
	for _, message := range route.messages {
		if err := handle(ctx, message); err != nil {
			return err
		}
	}
	return route.err
}

func (m *routedEventsClient) subscribeCalls() []auth0.SubscribeOptions {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

// cancelAfterEventsClient cancels the run once a set number of connections
// have ended, so a test can stop Run at an exact point. Run drives Subscribe
// from a single goroutine, so the count needs no guard.
type cancelAfterEventsClient struct {
	auth0.EventsClient
	after  int
	cancel context.CancelFunc
	calls  int
}

func (m *cancelAfterEventsClient) Subscribe(ctx context.Context, opts auth0.SubscribeOptions, handle func(context.Context, auth0.EventMessage) error) error {
	err := m.EventsClient.Subscribe(ctx, opts, handle)
	m.calls++
	if m.calls >= m.after {
		m.cancel()
	}
	return err
}

// mockOffsetStore keeps the offset in memory and counts writes.
//
// Save drops an empty offset exactly as the KV store does. Mirroring that
// matters: a mock that let an empty Save clear the offset would report the
// expired-offset recovery as working when the real store silently keeps the
// dead value.
type mockOffsetStore struct {
	offset   string
	loadErr  error
	saveErr  error
	clearErr error
	saves    []string
	clears   int
	loadCall int
}

func (m *mockOffsetStore) Load(context.Context) (string, error) {
	m.loadCall++
	if m.loadErr != nil {
		return "", m.loadErr
	}
	return m.offset, nil
}

func (m *mockOffsetStore) Save(_ context.Context, offset string) error {
	if m.saveErr != nil {
		return m.saveErr
	}
	if offset == "" {
		return nil
	}
	m.saves = append(m.saves, offset)
	m.offset = offset
	return nil
}

func (m *mockOffsetStore) Clear(context.Context) error {
	if m.clearErr != nil {
		return m.clearErr
	}
	m.clears++
	m.offset = ""
	return nil
}

// mockProvisioner records requests and returns a scripted outcome.
type mockProvisioner struct {
	err   error
	calls int
}

func (m *mockProvisioner) Provision(context.Context, Request) (Result, error) {
	m.calls++
	if m.err != nil {
		return Result{}, m.err
	}
	return Result{Outcome: OutcomeProvisioned, MemberID: "member-1"}, nil
}

// userEvent builds a stream message wrapping a verified database user.
func userEvent(offset, userID string) auth0.EventMessage {
	return auth0.EventMessage{
		Offset: offset,
		Type:   EventTypeUserUpdated,
		Data: []byte(`{"offset":"` + offset + `","event":{` +
			`"id":"evt_1","type":"user.updated","time":"2026-08-26T00:00:00Z",` +
			`"data":{"object":{"user_id":"` + userID + `","username":"psmith",` +
			`"email":"p@example.com","email_verified":true,` +
			`"identities":[{"connection":"Username-Password-Authentication"}]}}}}`),
	}
}

// mockAnnouncer records the requests it is handed.
type mockAnnouncer struct {
	requests []Request
}

func (m *mockAnnouncer) Announce(_ context.Context, req Request) {
	m.requests = append(m.requests, req)
}

func newTestConsumer(t *testing.T, events auth0.EventsClient, provisioner Orchestrator, offsets OffsetStore) *Consumer {
	t.Helper()

	consumer, err := NewConsumer(
		WithEventsClient(events),
		WithProvisioner(provisioner),
		WithOffsetStore(offsets),
		WithReplayWindow(24*time.Hour),
	)
	require.NoError(t, err)

	consumer.now = func() time.Time { return time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC) }
	// The reconnect paths are what these tests exercise; the production
	// backoff would make them sleep for seconds to see three attempts.
	consumer.minBackoff = time.Millisecond
	consumer.maxBackoff = 2 * time.Millisecond
	return consumer
}

func TestNewConsumerValidation(t *testing.T) {
	t.Run("every dependency is required", func(t *testing.T) {
		_, err := NewConsumer()
		require.Error(t, err)

		_, err = NewConsumer(WithEventsClient(&mockEventsClient{}))
		require.Error(t, err)

		_, err = NewConsumer(
			WithEventsClient(&mockEventsClient{}),
			WithProvisioner(&mockProvisioner{}),
		)
		require.Error(t, err)
	})

	t.Run("defaults to the two user event types", func(t *testing.T) {
		consumer, err := NewConsumer(
			WithEventsClient(&mockEventsClient{}),
			WithProvisioner(&mockProvisioner{}),
			WithOffsetStore(&mockOffsetStore{}),
		)
		require.NoError(t, err)
		assert.Equal(t, []string{EventTypeUserCreated, EventTypeUserUpdated}, consumer.eventTypes)
	})
}

func TestConsumerHandle(t *testing.T) {
	ctx := context.Background()

	t.Run("a position marker advances the offset without provisioning", func(t *testing.T) {
		provisioner := &mockProvisioner{}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		err := consumer.handle(ctx, auth0.EventMessage{Offset: "o1", Type: auth0.EventTypeOffsetOnly})

		require.NoError(t, err)
		assert.Equal(t, []string{"o1"}, offsets.saves)
		assert.Zero(t, provisioner.calls, "a marker carries no event")
	})

	t.Run("a user event is provisioned and its offset recorded", func(t *testing.T) {
		provisioner := &mockProvisioner{}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		err := consumer.handle(ctx, userEvent("o2", "auth0|1"))

		require.NoError(t, err)
		assert.Equal(t, 1, provisioner.calls)
		assert.Equal(t, []string{"o2"}, offsets.saves)
	})

	t.Run("a user event is announced even when provisioning fails", func(t *testing.T) {
		provisioner := &mockProvisioner{err: errs.NewUnexpected("cdp down")}
		announcer := &mockAnnouncer{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, &mockOffsetStore{})
		consumer.announcer = announcer

		err := consumer.handle(ctx, userEvent("o2a", "auth0|1"))

		require.Error(t, err, "the provisioning failure still reconnects")
		require.Len(t, announcer.requests, 1)
		assert.Equal(t, "auth0|1", announcer.requests[0].UserID)
	})

	t.Run("a consumer with no announcer still provisions", func(t *testing.T) {
		provisioner := &mockProvisioner{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, &mockOffsetStore{})

		require.NoError(t, consumer.handle(ctx, userEvent("o2b", "auth0|1")))
		assert.Equal(t, 1, provisioner.calls)
	})

	t.Run("an unparseable event is skipped rather than retried forever", func(t *testing.T) {
		provisioner := &mockProvisioner{}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		err := consumer.handle(ctx, auth0.EventMessage{
			Offset: "o3",
			Type:   EventTypeUserUpdated,
			Data:   []byte(`{"event":{"id":"evt_1","type":"user.updated","data":{}}}`),
		})

		require.NoError(t, err)
		assert.Zero(t, provisioner.calls)
		assert.Equal(t, []string{"o3"}, offsets.saves, "the stream must move past it")
	})

	t.Run("a validation failure is permanent and skipped", func(t *testing.T) {
		provisioner := &mockProvisioner{err: errs.NewValidation("user_id is required")}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		err := consumer.handle(ctx, userEvent("o4", "auth0|1"))

		require.NoError(t, err)
		assert.Equal(t, []string{"o4"}, offsets.saves)
	})

	t.Run("a transient failure holds the offset back so the event is retried", func(t *testing.T) {
		provisioner := &mockProvisioner{err: errors.New("CDP unavailable")}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		err := consumer.handle(ctx, userEvent("o5", "auth0|1"))

		require.Error(t, err)
		assert.Empty(t, offsets.saves, "not advancing is what makes the reconnect replay it")
	})

	t.Run("one event cannot wedge the stream forever", func(t *testing.T) {
		provisioner := &mockProvisioner{err: errors.New("CDP unavailable")}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		var lastErr error
		for i := 0; i < maxEventAttempts; i++ {
			lastErr = consumer.handle(ctx, userEvent("o6", "auth0|1"))
		}

		require.NoError(t, lastErr, "the final attempt gives up and moves on")
		assert.Equal(t, []string{"o6"}, offsets.saves)
		assert.Equal(t, maxEventAttempts, provisioner.calls)
	})

	t.Run("a replayed success does not reprieve the event that keeps failing", func(t *testing.T) {
		// Delivery is at-least-once, so reconnecting replays events that
		// already succeeded ahead of the one that did not. If those cleared
		// the count, the poison event would sit at attempt one forever and
		// never reach the ceiling that exists to move past it.
		provisioner := &mockProvisioner{}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		var lastErr error
		for i := 0; i < maxEventAttempts; i++ {
			provisioner.err = errors.New("CDP unavailable")
			lastErr = consumer.handle(ctx, userEvent("poison", "auth0|1"))

			provisioner.err = nil
			require.NoError(t, consumer.handle(ctx, userEvent("replayed-ok", "auth0|2")),
				"the replayed event succeeds, as it did the first time")
		}

		require.NoError(t, lastErr, "the ceiling must have been reached and the event moved past")
		assert.Contains(t, offsets.saves, "poison", "the poison event's offset must finally advance")
	})

	t.Run("a different event resets the failure count", func(t *testing.T) {
		provisioner := &mockProvisioner{err: errors.New("CDP unavailable")}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		for i := 0; i < maxEventAttempts-1; i++ {
			require.Error(t, consumer.handle(ctx, userEvent("o7", "auth0|1")))
		}
		require.Error(t, consumer.handle(ctx, userEvent("o8", "auth0|2")))

		assert.Empty(t, offsets.saves, "neither event has been abandoned yet")
	})

	t.Run("a rate limit never spends one of the event's attempts", func(t *testing.T) {
		// The ceiling exists to move past a message that cannot be processed.
		// A shared budget being spent elsewhere says nothing about this
		// message, so counting it would abandon a healthy user — and then the
		// next one, for as long as the limit held.
		provisioner := &mockProvisioner{err: errs.NewRateLimited("CDP resolve was rate limited", 0)}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		for i := 0; i < maxEventAttempts*2; i++ {
			require.Error(t, consumer.handle(ctx, userEvent("o9", "auth0|1")),
				"the connection ends so Run can wait, but the event is not at fault")
		}

		assert.Empty(t, offsets.saves, "the event must still be there once the budget frees up")
		assert.Zero(t, consumer.provisionAttempts.count, "no attempt may be charged to the event")
	})

	t.Run("an ordinary failure after a rate limit still reaches the ceiling", func(t *testing.T) {
		// The exemption is for the rate limit alone; it must not leave the
		// event permanently un-abandonable.
		provisioner := &mockProvisioner{err: errs.NewRateLimited("CDP resolve was rate limited", 0)}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, &mockEventsClient{}, provisioner, offsets)

		require.Error(t, consumer.handle(ctx, userEvent("o10", "auth0|1")))

		provisioner.err = errors.New("CDP unavailable")
		var lastErr error
		for i := 0; i < maxEventAttempts; i++ {
			lastErr = consumer.handle(ctx, userEvent("o10", "auth0|1"))
		}

		require.NoError(t, lastErr, "the ceiling still applies to genuine failures")
		assert.Equal(t, []string{"o10"}, offsets.saves)
	})
}

func TestConsumerRunRateLimit(t *testing.T) {
	t.Run("the offset survives a rate limit and is resumed from", func(t *testing.T) {
		// Whichever end refused, the position is still good: the consumer must
		// wait and come back to it rather than treat the offset as suspect and
		// replay the whole window.
		events := &mockEventsClient{
			errs: []error{errs.NewRateLimited("CDP resolve was rate limited", 5*time.Millisecond)},
		}
		offsets := &mockOffsetStore{offset: "o1"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < 2 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		calls := events.subscribeCalls()
		require.GreaterOrEqual(t, len(calls), 2)
		assert.Equal(t, "o1", calls[1].From, "the offset was never at fault")
		assert.Zero(t, offsets.clears, "a rate limit is not a reason to discard the position")
	})

	t.Run("an oversized Retry-After is capped and the consumer reconnects", func(t *testing.T) {
		// The hint is upstream input. Honouring it verbatim would park the only
		// stream reader, still holding the Lease, for as long as it asked.
		events := &mockEventsClient{
			errs: []error{errs.NewRateLimited("CDP resolve was rate limited", 1000*time.Hour)},
		}
		offsets := &mockOffsetStore{offset: "o1"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		consumer.maxRateLimitWait = 5 * time.Millisecond

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() {
			for len(events.subscribeCalls()) < 2 && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		calls := events.subscribeCalls()
		require.GreaterOrEqual(t, len(calls), 2, "the consumer must reconnect within the capped wait")
		assert.Equal(t, "o1", calls[1].From)
	})

	t.Run("repeated rate limits do not exhaust the barren-offset guard", func(t *testing.T) {
		// A 429 is answered before Auth0 ever looks at the offset, so a run of
		// them delivers nothing and looks exactly like a poisoned cursor. They
		// must not be counted, or a busy few minutes costs a 24h replay.
		events := &mockEventsClient{
			alwaysErr: errs.NewRateLimited("auth0 events stream is rate limited", 0),
		}
		offsets := &mockOffsetStore{offset: "o1"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < maxBarrenReconnects+2 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		assert.Zero(t, offsets.clears, "the offset is still good; only the budget was spent")
		for i, call := range events.subscribeCalls() {
			assert.Equal(t, "o1", call.From, "connection %d must resume from the stored offset", i)
		}
	})
}

func TestConsumerSubscribeOptions(t *testing.T) {
	ctx := context.Background()

	t.Run("a cold start reaches back by the replay window", func(t *testing.T) {
		consumer := newTestConsumer(t, &mockEventsClient{}, &mockProvisioner{}, &mockOffsetStore{})

		opts, err := consumer.subscribeOptions(ctx)

		require.NoError(t, err)
		assert.Empty(t, opts.From)
		assert.Equal(t, time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC), opts.FromTimestamp,
			"leaving both unset would silently start at the latest events")
	})

	t.Run("a stored offset resumes from it", func(t *testing.T) {
		consumer := newTestConsumer(t, &mockEventsClient{}, &mockProvisioner{}, &mockOffsetStore{offset: "o9"})

		opts, err := consumer.subscribeOptions(ctx)

		require.NoError(t, err)
		assert.Equal(t, "o9", opts.From)
		assert.True(t, opts.FromTimestamp.IsZero())
	})
}

func TestConsumerOffsetAge(t *testing.T) {
	ctx := context.Background()

	// Age is what separates a connected-but-stalled reader from a quiet one:
	// leadership and connection state look healthy in both.
	newAgingConsumer := func(t *testing.T, clock *time.Time) *Consumer {
		t.Helper()
		consumer := newTestConsumer(t, &mockEventsClient{}, &mockProvisioner{}, &mockOffsetStore{})
		consumer.now = func() time.Time { return *clock }
		consumer.recordAdvance()
		return consumer
	}

	t.Run("age climbs while the offset stands still", func(t *testing.T) {
		clock := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
		consumer := newAgingConsumer(t, &clock)

		assert.Zero(t, consumer.offsetAge())
		clock = clock.Add(90 * time.Second)
		assert.Equal(t, 90*time.Second, consumer.offsetAge())
	})

	t.Run("an offset-only marker resets it, so a quiet stream does not alarm", func(t *testing.T) {
		// These markers are exactly the heartbeat that keeps a quiet stream's
		// position fresh, so they must count as the offset advancing.
		clock := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
		consumer := newAgingConsumer(t, &clock)

		clock = clock.Add(10 * time.Minute)
		require.NoError(t, consumer.handle(ctx, auth0.EventMessage{Offset: "o1", Type: auth0.EventTypeOffsetOnly}))

		assert.Zero(t, consumer.offsetAge())
	})

	t.Run("a terminal error frame does not reset it", func(t *testing.T) {
		// It moves nothing, and treating it as freshness would hide the exact
		// stall this signal exists to expose.
		clock := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
		consumer := newAgingConsumer(t, &clock)

		clock = clock.Add(10 * time.Minute)
		require.NoError(t, consumer.handle(ctx, auth0.EventMessage{Offset: "o1", Type: auth0.EventTypeError}))

		assert.Equal(t, 10*time.Minute, consumer.offsetAge())
	})

	t.Run("a failed save does not count as an advance", func(t *testing.T) {
		clock := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
		consumer := newAgingConsumer(t, &clock)
		consumer.offsets = &mockOffsetStore{saveErr: errors.New("bucket unavailable")}

		clock = clock.Add(5 * time.Minute)
		require.Error(t, consumer.handle(ctx, auth0.EventMessage{Offset: "o1", Type: auth0.EventTypeOffsetOnly}))

		assert.Equal(t, 5*time.Minute, consumer.offsetAge(), "the position did not actually move")
	})
}

func TestConsumerRun(t *testing.T) {
	t.Run("an expired offset restarts from the replay window", func(t *testing.T) {
		events := &mockEventsClient{errs: []error{auth0.ErrOffsetExpired}}
		offsets := &mockOffsetStore{offset: "stale"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			// Two connections is enough to see the recovery: the first is
			// rejected, the second must not reuse the dead offset.
			for len(events.subscribeCalls()) < 2 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		calls := events.subscribeCalls()
		require.GreaterOrEqual(t, len(calls), 2)
		assert.Equal(t, "stale", calls[0].From)
		assert.Empty(t, calls[1].From, "the dead offset must be dropped")
		assert.False(t, calls[1].FromTimestamp.IsZero())
		assert.Positive(t, offsets.clears, "the stored offset must be cleared, not overwritten with an empty save")
	})

	t.Run("a clean close reconnects without backing off", func(t *testing.T) {
		events := &mockEventsClient{
			messages: [][]auth0.EventMessage{{userEvent("o10", "auth0|1")}},
		}
		offsets := &mockOffsetStore{}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		assert.Greater(t, len(events.subscribeCalls()), 1, "Auth0 cycles connections; idling for a second each time would stall the consumer")
		assert.Equal(t, "o10", offsets.offset)
	})

	t.Run("a clear that fails backs off instead of spinning on the dead offset", func(t *testing.T) {
		events := &mockEventsClient{alwaysErr: auth0.ErrOffsetExpired}
		offsets := &mockOffsetStore{offset: "stale", clearErr: errors.New("bucket unavailable")}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		// This one is about the wait itself, so it needs a backoff long
		// enough that spinning and backing off produce different counts.
		consumer.minBackoff = 50 * time.Millisecond
		consumer.maxBackoff = 50 * time.Millisecond

		ctx, cancel := context.WithTimeout(context.Background(), 220*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		assert.LessOrEqual(t, len(events.subscribeCalls()), 6,
			"a still-stored dead offset earns the same rejection, so reconnecting must wait")
	})

	// An offset can also expire mid-stream, after the HTTP 200, and Auth0 only
	// says so with an in-band `event: error` whose payload shape is not
	// documented. The consumer therefore watches its own progress instead of
	// reading that payload, which also covers any other way a cursor can go
	// permanently bad.
	t.Run("an offset that only ever fails is abandoned for the replay window", func(t *testing.T) {
		events := &mockEventsClient{alwaysErr: auth0.ErrStreamTerminated}
		offsets := &mockOffsetStore{offset: "poisoned"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < maxBarrenReconnects+1 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		calls := events.subscribeCalls()
		require.Greater(t, len(calls), maxBarrenReconnects)
		for i := 0; i < maxBarrenReconnects; i++ {
			assert.Equal(t, "poisoned", calls[i].From, "attempt %d should still be trying the stored offset", i)
		}
		assert.Positive(t, offsets.clears, "the offset must be cleared, not retried forever")
		assert.Empty(t, calls[maxBarrenReconnects].From, "the next attempt must not reuse it")
		assert.False(t, calls[maxBarrenReconnects].FromTimestamp.IsZero(), "it must fall back to the replay window")
	})

	t.Run("a frame that always fails is not answered by replaying the window again and again", func(t *testing.T) {
		// The replay reads up to the frame, saves the offset just before it
		// and fails there again. Without a ceiling the barren guard sends it
		// round for as long as the frame stays in the window, re-reading the
		// whole window every time.
		events := &stuckFrameEventsClient{
			window:    []auth0.EventMessage{userEvent("w1", "auth0|1"), userEvent("before-poison", "auth0|2")},
			failure:   auth0.ErrStreamTerminated,
			stopAfter: 3*maxBarrenReconnects + 10,
		}
		offsets := &mockOffsetStore{offset: "before-poison"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		consumer.stuckBackoff = time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		events.cancel = cancel
		consumer.Run(ctx)

		require.GreaterOrEqual(t, len(events.subscribeCalls()), events.stopAfter,
			"the point of this test is many failed connections")
		assert.Equal(t, 1, events.replays(), "one replay per position, not one per round")
		assert.Equal(t, 1, offsets.clears)
		assert.Equal(t, "before-poison", offsets.offset, "the position is held, not thrown away again")
	})

	t.Run("the stuck offset is retried slowly rather than in the ordinary reconnect loop", func(t *testing.T) {
		events := &stuckFrameEventsClient{
			window:  []auth0.EventMessage{userEvent("before-poison", "auth0|1")},
			failure: auth0.ErrStreamTerminated,
		}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, &mockOffsetStore{offset: "before-poison"})
		consumer.stuckBackoff = time.Hour

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			consumer.Run(ctx)
		}()

		// Three barren tries, the replay, three more barren tries, then the
		// long wait.
		want := 2*maxBarrenReconnects + 1
		require.Eventually(t, func() bool { return len(events.subscribeCalls()) >= want },
			2*time.Second, time.Millisecond)
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-done

		assert.Equal(t, want, len(events.subscribeCalls()),
			"once the replay has led back to the same offset the consumer must wait")
	})

	t.Run("a marker repeating the held offset does not lift the hold", func(t *testing.T) {
		// Any message counts as progress for the barren guard, but only a new
		// position proves the frame behind the held offset has been passed.
		events := &mockEventsClient{
			messages:  [][]auth0.EventMessage{{{Offset: "first", Type: auth0.EventTypeOffsetOnly}}},
			alwaysErr: auth0.ErrStreamTerminated,
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		consumer := newTestConsumer(t, &cancelAfterEventsClient{EventsClient: events, after: 1, cancel: cancel},
			&mockProvisioner{}, &mockOffsetStore{offset: "first"})
		consumer.replayedOffset, consumer.replayedAt = "first", consumer.now()

		consumer.Run(ctx)

		assert.Equal(t, "first", consumer.replayedOffset)
	})

	t.Run("saving a new position lifts the hold", func(t *testing.T) {
		events := &mockEventsClient{
			messages:  [][]auth0.EventMessage{{{Offset: "second", Type: auth0.EventTypeOffsetOnly}}},
			alwaysErr: auth0.ErrStreamTerminated,
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		consumer := newTestConsumer(t, &cancelAfterEventsClient{EventsClient: events, after: 1, cancel: cancel},
			&mockProvisioner{}, &mockOffsetStore{offset: "first"})
		consumer.replayedOffset, consumer.replayedAt = "first", consumer.now()

		consumer.Run(ctx)

		assert.Empty(t, consumer.replayedOffset, "reading on past the held offset proves the frame behind it was passed")
	})

	t.Run("the hold lapses once a whole replay window has passed", func(t *testing.T) {
		// By then the failing frame has aged out of the window, and the
		// offset may have expired in a way Auth0 only reports in-band, so a
		// replay can cure it again.
		events := &mockEventsClient{alwaysErr: auth0.ErrStreamTerminated}
		offsets := &mockOffsetStore{offset: "first"}
		// Bounded, so a regression that keeps holding fails rather than
		// waiting out the hour.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// One past the barren count: Run stops before judging the connection
		// it was cancelled on, so the trip happens on the last one before it.
		consumer := newTestConsumer(t, &cancelAfterEventsClient{EventsClient: events, after: maxBarrenReconnects + 1, cancel: cancel},
			&mockProvisioner{}, offsets)
		consumer.stuckBackoff = time.Hour
		consumer.replayedOffset = "first"
		consumer.replayedAt = consumer.now().Add(-consumer.replayWindow - time.Minute)

		consumer.Run(ctx)

		assert.Equal(t, 1, offsets.clears, "a lapsed hold must allow the replay again")
	})

	t.Run("a replay split across connections does not lift the hold early", func(t *testing.T) {
		// The replay saves an earlier position and Auth0 recycles the
		// connection. Resuming from there saves the held offset and fails on
		// the same frame: a different offset was saved, but the frame was
		// never passed, so a second replay would be wasted.
		poison := auth0.ErrStreamTerminated
		events := &routedEventsClient{
			routes: map[string]eventsRoute{
				"":  {messages: []auth0.EventMessage{userEvent("B", "auth0|1")}},
				"B": {messages: []auth0.EventMessage{userEvent("P", "auth0|2")}, err: poison},
				"P": {err: poison},
			},
			stopAfter: 3*maxBarrenReconnects + 10,
		}
		offsets := &mockOffsetStore{offset: "P"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		consumer.stuckBackoff = time.Millisecond

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		events.cancel = cancel
		consumer.Run(ctx)

		replays := 0
		for _, call := range events.subscribeCalls() {
			if call.From == "" {
				replays++
			}
		}
		require.GreaterOrEqual(t, len(events.subscribeCalls()), events.stopAfter,
			"the point of this test is many failed connections")
		assert.Equal(t, 1, replays, "one replay per position, however many connections it spans")
		assert.Equal(t, "P", offsets.offset)
	})

	t.Run("a held offset is not released into the fast loop by a repeating marker", func(t *testing.T) {
		// Every connection delivers a marker repeating the held offset and
		// then fails. The marker is a message, but the cursor never moved, so
		// the consumer must stay on the slow retry.
		events := &mockEventsClient{
			alwaysMessages: []auth0.EventMessage{{Offset: "P", Type: auth0.EventTypeOffsetOnly}},
			alwaysErr:      auth0.ErrStreamTerminated,
		}
		offsets := &mockOffsetStore{offset: "P"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		consumer.stuckBackoff = time.Hour
		consumer.replayedOffset, consumer.replayedAt = "P", consumer.now()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			consumer.Run(ctx)
		}()

		require.Eventually(t, func() bool { return len(events.subscribeCalls()) >= maxBarrenReconnects },
			2*time.Second, time.Millisecond)
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-done

		assert.Equal(t, maxBarrenReconnects, len(events.subscribeCalls()),
			"the barren count must reach the hold, not reset on every marker")
		assert.Zero(t, offsets.clears)
	})

	t.Run("a lapsed hold replays even when every connection repeats a marker", func(t *testing.T) {
		events := &mockEventsClient{
			alwaysMessages: []auth0.EventMessage{{Offset: "P", Type: auth0.EventTypeOffsetOnly}},
			alwaysErr:      auth0.ErrStreamTerminated,
		}
		offsets := &mockOffsetStore{offset: "P"}
		// Bounded, so a regression that never trips fails rather than
		// spinning until the test binary times out.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		consumer := newTestConsumer(t, &cancelAfterEventsClient{EventsClient: events, after: maxBarrenReconnects + 1, cancel: cancel},
			&mockProvisioner{}, offsets)
		consumer.stuckBackoff = time.Hour
		consumer.replayedOffset = "P"
		consumer.replayedAt = consumer.now().Add(-consumer.replayWindow - time.Minute)

		consumer.Run(ctx)

		assert.Equal(t, 1, offsets.clears, "a lapsed hold must still be able to replay")
	})

	t.Run("a terminal error frame does not count as progress", func(t *testing.T) {
		// The poisoned connection delivers exactly one error frame. Counting
		// it as a message read would convince the guard the offset is fine and
		// switch off the only defence there is.
		events := &mockEventsClient{
			alwaysMessages: []auth0.EventMessage{{Offset: "poisoned", Type: auth0.EventTypeError, Data: []byte(`{}`)}},
			alwaysErr:      auth0.ErrStreamTerminated,
		}
		offsets := &mockOffsetStore{offset: "poisoned"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < maxBarrenReconnects+1 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		assert.Positive(t, offsets.clears, "an error frame is the failure, not evidence the offset works")
	})

	t.Run("a 200 that closes immediately without delivering is backed off", func(t *testing.T) {
		// Not a rotation. On the immediate-reconnect path this mints a token
		// and opens a connection as fast as the network allows, against an
		// API whose rate limit is shared with other services.
		events := &mockEventsClient{}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, &mockOffsetStore{offset: "healthy"})
		consumer.minBackoff = 40 * time.Millisecond
		consumer.maxBackoff = 40 * time.Millisecond

		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		assert.LessOrEqual(t, len(events.subscribeCalls()), 6,
			"an empty instant close must not reconnect at network speed")
	})

	t.Run("a rotation that lasted is still reconnected at once", func(t *testing.T) {
		// The floor is below any real rotation, so nothing on the healthy
		// path pays for it. A clock that jumps past the floor stands in for a
		// connection Auth0 held open for minutes.
		events := &mockEventsClient{}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, &mockOffsetStore{offset: "healthy"})
		consumer.minBackoff = 50 * time.Millisecond

		clock := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
		consumer.now = func() time.Time {
			clock = clock.Add(minHealthyConnection * 2)
			return clock
		}

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		assert.Greater(t, len(events.subscribeCalls()), 10,
			"a genuine rotation must reconnect immediately, not wait out the backoff")
	})

	t.Run("a quiet stream closing cleanly is never mistaken for a bad offset", func(t *testing.T) {
		// Auth0 recycles connections on purpose and a quiet one carries no
		// messages. That must not look like a poisoned cursor.
		events := &mockEventsClient{}
		offsets := &mockOffsetStore{offset: "healthy"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		require.Greater(t, len(events.subscribeCalls()), maxBarrenReconnects,
			"the point of this test is many clean reconnects")
		assert.Zero(t, offsets.clears, "a clean close says nothing about the offset")
		assert.Equal(t, "healthy", offsets.offset)
	})

	t.Run("a delivered message clears the suspicion", func(t *testing.T) {
		events := &mockEventsClient{
			messages: [][]auth0.EventMessage{
				nil,
				nil,
				{{Offset: "o1", Type: auth0.EventTypeOffsetOnly}},
			},
			errs:      []error{auth0.ErrStreamTerminated, auth0.ErrStreamTerminated, auth0.ErrStreamTerminated},
			alwaysErr: auth0.ErrStreamTerminated,
		}
		offsets := &mockOffsetStore{offset: "suspect"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < 4 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		assert.Zero(t, offsets.clears,
			"two failures then a message means the count restarts, so three total must not trip it")
	})

	t.Run("a refusal is retried slowly, not in the ordinary reconnect loop", func(t *testing.T) {
		// The contract says surface a 403 for a human rather than retry
		// blindly: a missing grant never heals by retrying, and a used-up
		// connection allowance is made worse by it.
		events := &mockEventsClient{alwaysErr: errs.NewForbidden("auth0 refused the events stream")}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, &mockOffsetStore{offset: "healthy"})
		consumer.refusalBackoff = 60 * time.Millisecond

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		consumer.Run(ctx)

		assert.LessOrEqual(t, len(events.subscribeCalls()), 3,
			"the refusal wait must apply instead of the ordinary reconnect backoff")
	})

	t.Run("a refusal never costs the stored offset", func(t *testing.T) {
		// A 403 is answered before Auth0 looks at the offset, so it is no
		// evidence at all that the offset is bad.
		events := &mockEventsClient{alwaysErr: errs.NewForbidden("auth0 refused the events stream")}
		offsets := &mockOffsetStore{offset: "healthy"}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, offsets)
		consumer.refusalBackoff = time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for len(events.subscribeCalls()) < maxBarrenReconnects+2 {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		consumer.Run(ctx)

		assert.Zero(t, offsets.clears, "a grant problem must not throw away a good position")
		assert.Equal(t, "healthy", offsets.offset)
	})

	t.Run("returns promptly when the context is already done", func(t *testing.T) {
		events := &mockEventsClient{}
		consumer := newTestConsumer(t, events, &mockProvisioner{}, &mockOffsetStore{})

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		consumer.Run(ctx)

		assert.Empty(t, events.subscribeCalls())
	})
}
