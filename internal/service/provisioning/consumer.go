// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// Reconnection backoff. Auth0 closes the stream every few minutes on purpose,
// so a clean close reconnects immediately and only failures back off.
const (
	minReconnectBackoff = 1 * time.Second
	maxReconnectBackoff = 30 * time.Second
)

// maxEventAttempts bounds how many times one message may break the connection
// before the consumer gives up on it and moves past.
//
// Without a ceiling a single user whose event keeps failing would wedge the
// stream for everyone behind them. For provisioning, skipping loses that user
// from this trigger only — the login self-heal and the population sweep still
// reach them. Neither repairs a skipped replica write: the replica stays behind
// until the user's next event or a backfill run.
const maxEventAttempts = 5

// maxBarrenReconnects bounds how many times the consumer will reconnect from
// the same offset, each time failing without reading a single message, before
// it treats that offset as poisoned and falls back to the replay window.
//
// This is the shape-independent half of the expired-offset defence. A 410
// arrives before the stream opens and is unambiguous, but Auth0 also ends an
// established stream with an in-band `event: error` that it documents as
// covering "an expired offset or a server-side problem" without documenting
// how to tell those apart. Rather than guess at a payload shape that cannot be
// verified, the consumer watches its own progress: an offset that produces
// nothing but failed connections is unusable whatever the reason, so this also
// catches any other way a cursor can become permanently poisoned.
//
// Only failures count. A clean close is Auth0's ordinary load-balancing
// recycle and says nothing about the offset, so a quiet stream cannot trip
// this. A genuine outage can, and the cost of that false positive is one
// bounded replay — which the design already calls cheap, because the gate
// drops anyone already provisioned before any CDP call is made.
const maxBarrenReconnects = 3

// stuckOffsetRetryInterval is the wait between attempts on an offset that is
// still barren after the replay window has already been tried for it.
//
// The replay cures a dead cursor, but not a position whose next frame fails
// deterministically: the replay re-reads the whole window, saves the same
// offset again and meets the same failure, and the barren guard would then
// send it round again for as long as that frame stays in the window. Every
// round re-reads every event in the window, each candidate a Management API
// read on a limit shared with the user-facing handlers. So one replay is
// allowed per position, and after that the offset is kept and retried slowly,
// at the cost of one failed connection per interval rather than a window.
const stuckOffsetRetryInterval = 5 * time.Minute

// offsetAgeInterval is how often the offset-age gauge is emitted.
const offsetAgeInterval = 1 * time.Minute

// minHealthyConnection is the shortest a clean, empty connection may last
// before it is treated as a fault rather than as Auth0's ordinary recycle.
//
// It is a floor, not an estimate of the rotation interval, and does not need
// to be accurate to be safe: Auth0 holds a stream open for minutes, so no
// genuine rotation comes near a second and nothing on the healthy path is
// delayed by this. What it stops is a peer answering 200 and closing at once,
// which on the immediate-reconnect path spins the reader as fast as the
// network allows.
const minHealthyConnection = 1 * time.Second

// forbiddenRetryInterval is the wait after a 403.
//
// The contract says to surface a 403 for a human rather than retry blindly.
// Auth0 answers it either because the read:events grant is missing, which no
// amount of retrying fixes, or because the tenant's concurrent-connection
// allowance is used up. The second is now unlikely — the tenant is Enterprise,
// so the cap is 8 and this service runs one reader — which makes the grant the
// first thing to check. The stream is not abandoned, because a revoked grant
// can be restored without a redeploy, but it is retried slowly and logged
// loudly enough to be noticed.
const forbiddenRetryInterval = 5 * time.Minute

// maxRateLimitWait caps a rate limit's Retry-After hint. The hint comes from an
// upstream response header, and this goroutine is the only stream reader and
// keeps the leader Lease while it sleeps, so a wrong or hostile value must not
// park provisioning for longer than this.
const maxRateLimitWait = 5 * time.Minute

// replicaApplyTimeout bounds one write to the user replica. This goroutine is
// the only stream reader and keeps the leader Lease while it waits, so a
// database that stops answering must not hold it. An expired write counts as
// the database being unavailable, and the event is retried.
const replicaApplyTimeout = 30 * time.Second

// Consumer reads the Auth0 events stream, applies the users it names to the
// user replica, and, when a provisioner is set, provisions them in CDP.
//
// Exactly one replica may run it. The stream has no competing-consumer
// semantics: every connection receives every event, so a second reader
// duplicates work rather than sharing it.
type Consumer struct {
	events       auth0.EventsClient
	provisioner  Orchestrator
	announcer    Announcer
	replica      Replica
	users        UserRecordReader
	offsets      OffsetStore
	eventTypes   []string
	replayWindow time.Duration
	now          func() time.Time

	// Reconnection backoff bounds. Fields rather than constants so tests can
	// exercise the reconnect paths without sleeping through them.
	minBackoff       time.Duration
	maxBackoff       time.Duration
	refusalBackoff   time.Duration
	stuckBackoff     time.Duration
	maxRateLimitWait time.Duration

	// applyTimeout is a field for the same reason.
	applyTimeout time.Duration

	// Failure bookkeeping for the message currently being retried. The replica
	// and provisioning count separately: with a shared count, the replica
	// giving up on an event would restart provisioning at attempt one on every
	// replay, and an event that fails in both would never be moved past.
	replicaAttempts   attempts
	provisionAttempts attempts

	// Progress bookkeeping for the offset the current connection resumed
	// from. Touched only by Run's goroutine.
	barrenOffset string
	barrenRuns   int
	processed    int

	// replayedOffset is the stored offset that last sent the consumer back to
	// the replay window, and replayedAt when. It is held until a position
	// after it is saved, or until a whole replay window has passed. Touched
	// only by Run's goroutine.
	replayedOffset string
	replayedAt     time.Time

	// atReplayedOffset reports whether the current connection has stood on
	// replayedOffset — resumed from it or saved it — so that the next
	// position it saves is known to lie beyond it. Touched only by Run's
	// goroutine.
	atReplayedOffset bool

	// lastAdvance is the local-clock time the offset last moved, as UnixNano.
	// The age reporter reads it from another goroutine.
	lastAdvance atomic.Int64
}

// ConsumerOption configures the consumer.
type ConsumerOption func(*Consumer)

// WithEventsClient sets the Auth0 events stream reader.
func WithEventsClient(client auth0.EventsClient) ConsumerOption {
	return func(c *Consumer) { c.events = client }
}

// WithProvisioner sets the orchestrator each event is handed to. It is
// optional: without one the consumer only feeds the user replica.
func WithProvisioner(orchestrator Orchestrator) ConsumerOption {
	return func(c *Consumer) { c.provisioner = orchestrator }
}

// WithAnnouncer sets the announcer that publishes the user_email_verified
// event. It is optional: without one, no event is published.
func WithAnnouncer(announcer Announcer) ConsumerOption {
	return func(c *Consumer) { c.announcer = announcer }
}

// Replica applies Auth0 user changes to the user replica.
type Replica interface {
	Apply(ctx context.Context, change userreplica.Change) error
}

// WithReplica sets the user replica every user event is applied to. It also
// subscribes the consumer to user.deleted, which only the replica acts on.
func WithReplica(replica Replica) ConsumerOption {
	return func(c *Consumer) {
		c.replica = replica
		c.eventTypes = append(c.eventTypes, EventTypeUserDeleted)
	}
}

// UserRecordReader reads a user's full record from the Auth0 Management API. It
// returns ServiceUnavailable when the read can succeed later; the event then
// waits for it.
type UserRecordReader interface {
	ReadUserRecord(ctx context.Context, userID string) (json.RawMessage, error)
}

// WithUserRecordReader sets where the full record is read when an event may omit
// fields the user has, or cannot be ordered against the stored user. Without
// one, an absent field is taken as cleared, and the event is taken as newer.
func WithUserRecordReader(reader UserRecordReader) ConsumerOption {
	return func(c *Consumer) { c.users = reader }
}

// WithOffsetStore sets where the stream position is persisted.
func WithOffsetStore(store OffsetStore) ConsumerOption {
	return func(c *Consumer) { c.offsets = store }
}

// WithReplayWindow sets how far back the consumer starts with no usable offset.
func WithReplayWindow(window time.Duration) ConsumerOption {
	return func(c *Consumer) { c.replayWindow = window }
}

// NewConsumer creates the events consumer.
func NewConsumer(options ...ConsumerOption) (*Consumer, error) {
	consumer := &Consumer{
		eventTypes:       []string{EventTypeUserCreated, EventTypeUserUpdated},
		replayWindow:     24 * time.Hour,
		now:              time.Now,
		minBackoff:       minReconnectBackoff,
		maxBackoff:       maxReconnectBackoff,
		refusalBackoff:   forbiddenRetryInterval,
		stuckBackoff:     stuckOffsetRetryInterval,
		maxRateLimitWait: maxRateLimitWait,
		applyTimeout:     replicaApplyTimeout,
	}
	for _, option := range options {
		option(consumer)
	}

	switch {
	case consumer.events == nil:
		return nil, errs.NewValidation("an events client is required")
	case consumer.provisioner == nil && consumer.replica == nil:
		return nil, errs.NewValidation("a user replica or a provisioning orchestrator is required")
	case consumer.offsets == nil:
		return nil, errs.NewValidation("an offset store is required")
	}

	consumer.lastAdvance.Store(consumer.now().UnixNano())

	return consumer, nil
}

// Run reads the stream until ctx is cancelled, reconnecting as needed.
func (c *Consumer) Run(ctx context.Context) {
	var reporter sync.WaitGroup
	reporter.Add(1)
	go func() {
		defer reporter.Done()
		c.reportOffsetAge(ctx)
	}()
	defer reporter.Wait()

	backoff := c.minBackoff

	for ctx.Err() == nil {
		opts, err := c.subscribeOptions(ctx)
		if err != nil {
			slog.ErrorContext(ctx, "could not read the stored events offset", "error", err)
			if !sleep(ctx, backoff) {
				return
			}
			backoff = c.nextBackoff(backoff)
			continue
		}

		slog.InfoContext(ctx, "connecting to the Auth0 events stream",
			"resuming", opts.From != "",
			"from_timestamp", opts.FromTimestamp,
			"event_types", opts.EventTypes,
			"offset_age_seconds", int64(c.offsetAge().Seconds()),
		)

		held := opts.From != "" && opts.From == c.replayedOffset
		c.atReplayedOffset = held

		processedBefore := c.processed
		openedAt := c.now()
		err = c.events.Subscribe(ctx, opts, c.handle)
		madeProgress := c.processed > processedBefore
		lasted := c.now().Sub(openedAt)

		// While the offset is held, only getting past it counts as progress
		// for the barren guard. A marker that repeats it, or an event that
		// fails without advancing, leaves the cursor exactly where the replay
		// already proved it cannot get past, and counting either would drop
		// the consumer out of the hold and back into the fast reconnect loop.
		// advance lifts the hold the moment a later position is saved.
		progressed := madeProgress
		if held && c.replayedOffset != "" {
			progressed = false
		}

		switch {
		case ctx.Err() != nil:
			return

		case err == nil:
			// Auth0 cycles connections for load balancing. Reconnecting at
			// once is expected; backing off here would idle the consumer for
			// no reason every few minutes. A clean close says nothing about
			// the offset even when it carried no messages, so the barren
			// count starts over.
			c.forgetBarrenOffset()

			if !madeProgress && lasted < minHealthyConnection {
				// A 200 answered and closed immediately is not a rotation. On
				// the immediate-reconnect path it becomes a hot loop that
				// mints a token and opens a connection as fast as the network
				// allows, against an API whose rate limit is shared with other
				// services. The backoff is left to escalate instead.
				slog.WarnContext(ctx, "Auth0 events stream closed immediately without delivering, backing off",
					"lasted", lasted,
					"retry_in", backoff,
				)
				if !sleep(ctx, backoff) {
					return
				}
				backoff = c.nextBackoff(backoff)
				continue
			}

			backoff = c.minBackoff
			continue

		case errors.Is(err, auth0.ErrOffsetExpired):
			// Auth0 has aged our position out of the stream. Restarting from
			// the replay window re-reads more than needed, which the gate
			// absorbs, rather than skipping whatever fell in the gap.
			slog.WarnContext(ctx, "stored events offset has expired, restarting from the replay window",
				"replay_window", c.replayWindow,
			)
			if !c.restartFromReplayWindow(ctx) {
				// The dead offset is still stored, so reconnecting now would
				// present it again and earn the same rejection.
				if !sleep(ctx, backoff) {
					return
				}
				backoff = c.nextBackoff(backoff)
				continue
			}
			backoff = c.minBackoff
			continue
		}

		// The connection failed. If it also read nothing, and the one before
		// it did the same from this offset, the offset itself is the common
		// factor — which is the only signal available when Auth0 ends an
		// established stream in-band without documenting how to read why.
		//
		// Refusals and rate limits are excluded. A 401, 403 or 429 is answered
		// before the offset is ever looked at, so counting them would throw
		// away a perfectly good position over a missing grant or a busy
		// minute, and buy a needless replay once it clears.
		limited, isRateLimited := rateLimit(err)
		if !refused(err) && !isRateLimited && c.barren(opts.From, progressed) {
			if opts.From == c.replayedOffset && c.now().Sub(c.replayedAt) < c.replayWindow {
				// The replay already ran for this position and led straight
				// back to it, so the window cannot cure it. Another replay
				// would only re-read the window; the offset is held and
				// retried slowly instead, and the offset-age gauge carries
				// the stall.
				//
				// The hold lapses once a whole window has passed. By then the
				// frame that failed has aged out of the window, and the offset
				// may have expired in a way Auth0 reports only in-band, so a
				// replay can cure it again — at most one per window.
				slog.ErrorContext(ctx, "events offset still fails after a replay led back to it, holding it rather than replaying again",
					"error", err,
					"retry_in", c.stuckBackoff,
				)
				if !sleep(ctx, c.stuckBackoff) {
					return
				}
				continue
			}

			slog.ErrorContext(ctx, "events offset has produced only failed connections, restarting from the replay window",
				"error", err,
				"attempts", maxBarrenReconnects,
				"replay_window", c.replayWindow,
			)
			if c.restartFromReplayWindow(ctx) {
				c.replayedOffset, c.replayedAt = opts.From, c.now()
				backoff = c.minBackoff
				continue
			}
		}

		wait := backoff
		switch {
		case isRateLimited:
			// Either end can rate limit: Auth0 refusing the stream connection,
			// or CDP refusing a call while an event was being provisioned.
			// Both mean wait rather than press on, and neither is the current
			// event's fault, so handle counted no attempt against it.
			// The hint is bounded here as well as at parse time, so any
			// RateLimited, however it was built, is covered.
			if limited.RetryAfter > 0 {
				wait = min(limited.RetryAfter, c.maxRateLimitWait)
			}
			slog.WarnContext(ctx, "rate limited, pausing before reconnecting",
				"error", err,
				"retry_after", limited.RetryAfter,
				"retry_in", wait,
			)
			if !sleep(ctx, wait) {
				return
			}
			// With no Retry-After to honour the backoff still has to grow, or
			// a limit that outlasts one wait is met at the same interval
			// forever.
			backoff = c.nextBackoff(backoff)
			continue

		case refused(err):
			// Named rather than left to the generic line, because the two
			// causes need different people and the ordinary reconnect message
			// would bury both under a stream that looks merely flaky.
			wait = c.refusalBackoff
			slog.ErrorContext(ctx, "Auth0 refused the events stream, needs a human",
				"error", err,
				"causes", "the read:events grant is missing or was revoked, or the tenant's concurrent connection allowance is used up (Enterprise: 8, this service uses 1)",
				"retry_in", wait,
			)
			if !sleep(ctx, wait) {
				return
			}
			continue
		}

		slog.ErrorContext(ctx, "Auth0 events stream ended, reconnecting",
			"error", err,
			"retry_in", wait,
		)
		if !sleep(ctx, wait) {
			return
		}
		backoff = c.nextBackoff(backoff)
	}
}

// subscribeOptions decides where the next connection resumes from.
func (c *Consumer) subscribeOptions(ctx context.Context) (auth0.SubscribeOptions, error) {
	offset, err := c.offsets.Load(ctx)
	if err != nil {
		return auth0.SubscribeOptions{}, err
	}

	opts := auth0.SubscribeOptions{
		From:       offset,
		EventTypes: c.eventTypes,
	}
	if offset == "" {
		// Without one of these the stream starts at the latest events and
		// silently skips everything that happened while we were away.
		opts.FromTimestamp = c.now().Add(-c.replayWindow)
	}
	return opts, nil
}

// handle processes one message from the stream.
//
// Returning an error ends the connection without advancing the offset, so the
// next connection replays from the last message that was fully processed.
func (c *Consumer) handle(ctx context.Context, message auth0.EventMessage) error {
	if message.Type == auth0.EventTypeError {
		// The client surfaces this as a terminal error from Subscribe. Not
		// advancing means the message is seen again, which is correct: it says
		// nothing about the event that follows it.
		//
		// Deliberately not counted as progress. It is the failure itself, and
		// a poisoned offset delivers exactly one of these per connection —
		// counting it would tell the barren guard the offset is fine and
		// disable the very defence it exists to provide.
		return nil
	}

	c.processed++

	if message.Type == auth0.EventTypeOffsetOnly {
		// Carries no event, but it does move the position. Recording it is
		// what keeps a quiet stream from replaying the whole window on the
		// next reconnect.
		return c.advance(ctx, message.Offset)
	}

	// The shape is logged, not the contents: an Auth0 user event carries
	// email, username and user id in cleartext. Keys are enough to tell a
	// wrong field path from a genuinely absent field.
	slog.DebugContext(ctx, "received Auth0 event",
		"event_type", message.Type,
		"data_bytes", len(message.Data),
		"data_keys", topLevelKeys(message.Data),
	)

	event, record, err := parseStreamRecord(message.Data)
	if err != nil {
		// Re-reading the same bytes cannot help, so move past it rather than
		// reconnecting onto the same failure.
		slog.WarnContext(ctx, "skipping unparseable Auth0 event",
			"error", err,
			"event_type", message.Type,
		)
		c.count(ctx, event, "", "rejected")
		return c.advance(ctx, message.Offset)
	}

	if c.replica != nil {
		if err := c.applyReplica(ctx, message, event, record); err != nil {
			return err
		}
	}
	if c.provisioner == nil || event.Type == EventTypeUserDeleted {
		return c.advance(ctx, message.Offset)
	}

	// Only provisioning reads the typed record, so a record that does not fit
	// it is skipped for provisioning alone; the replica has already stored it.
	user, err := decodeEventUser(record)
	if err != nil {
		slog.WarnContext(ctx, "skipping provisioning for an Auth0 event that does not match the expected user shape",
			"error", err,
			"event_id", event.ID,
			"event_type", event.Type,
		)
		c.count(ctx, event, "", "rejected")
		return c.advance(ctx, message.Offset)
	}

	request := user.ToRequest()

	slog.InfoContext(ctx, "processing Auth0 event",
		"event_id", event.ID,
		"event_type", event.Type,
		"user_id", redaction.Redact(request.UserID),
		"email_verified", payloadFlag(request.EmailVerified),
		"has_cdp_uuid", request.StoredCDPUUID != "",
		"has_database_identity", request.HasDatabaseIdentity,
	)

	// Announced before provisioning, and independent of its outcome: a skipped
	// or failed CDP attempt says nothing about whether the user's verified
	// email should reach other services. It never fails the event.
	if c.announcer != nil {
		c.announcer.Announce(ctx, request)
	}

	result, err := c.provisioner.Provision(ctx, request)
	if err != nil {
		var validation errs.Validation
		if errors.As(err, &validation) {
			slog.WarnContext(ctx, "skipping invalid Auth0 event",
				"error", err,
				"event_id", event.ID,
			)
			c.count(ctx, event, request.UserID, "rejected")
			return c.advance(ctx, message.Offset)
		}

		// A rate limit is the shared CDP budget being spent elsewhere, not a
		// defect in this event, so it must not consume one of the event's
		// bounded attempts — a window outlasting the ceiling would otherwise
		// abandon every user in front of the reader for as long as it held.
		// Returning ends the connection and hands the wait to Run, which
		// honours Retry-After before resuming from this same offset.
		var rateLimited errs.RateLimited
		if errors.As(err, &rateLimited) {
			slog.WarnContext(ctx, "provisioning is rate limited, this event will be retried after the wait",
				"event_id", event.ID,
				"user_id", redaction.Redact(request.UserID),
				"retry_after", rateLimited.RetryAfter,
			)
			c.count(ctx, event, request.UserID, "rate_limited")
			return err
		}

		if c.provisionAttempts.exhausted(message.Offset) {
			slog.ErrorContext(ctx, "giving up on an event after repeated failures, moving past it",
				"error", err,
				"event_id", event.ID,
				"user_id", redaction.Redact(request.UserID),
				"attempts", maxEventAttempts,
			)
			c.count(ctx, event, request.UserID, "abandoned")
			return c.advance(ctx, message.Offset)
		}

		slog.ErrorContext(ctx, "provisioning failed, reconnecting to retry the event",
			"error", err,
			"event_id", event.ID,
			"user_id", redaction.Redact(request.UserID),
			"attempt", c.provisionAttempts.count,
		)
		c.count(ctx, event, request.UserID, "failed")
		return err
	}

	// Only the event that was failing clears the count. Delivery is
	// at-least-once, so a reconnect replays events that already succeeded
	// ahead of the one that did not; clearing on any of those would hold the
	// poison event at attempt one forever and the ceiling would never arrive.
	if message.Offset == c.provisionAttempts.offset {
		c.provisionAttempts.forget()
	}

	slog.InfoContext(ctx, "completed Auth0 event",
		"event_id", event.ID,
		"event_type", event.Type,
		"user_id", redaction.Redact(request.UserID),
		"outcome", string(result.Outcome),
		"reason", result.Reason,
	)
	c.count(ctx, event, request.UserID, string(result.Outcome))

	return c.advance(ctx, message.Offset)
}

// applyReplica applies the event to the user replica.
//
// A failure ends the connection so the event is retried. While the database is
// unavailable the event waits for it and no attempt is counted: no event behind
// it could be applied either, and a deletion that is dropped leaves the user's
// data in the replica for good, since a deleted user has no next event. Any
// other failure is retried up to the same ceiling as provisioning, past which
// the event is dropped, because a poisoned event must not wedge the stream for
// everyone behind it. A rate limit, an Auth0 outage or a refused credential
// while reading the user's full record is not the event's fault and is not
// counted either. It returns nil when the event is dropped or applied, and the
// error when the connection should end.
func (c *Consumer) applyReplica(ctx context.Context, message auth0.EventMessage, event Event, record json.RawMessage) error {
	kind := userreplica.KindUpsert
	if event.Type == EventTypeUserDeleted {
		kind = userreplica.KindDelete
	}
	eventTime, _ := time.Parse(time.RFC3339Nano, event.Time)

	err := c.applyChange(ctx, event, userreplica.Change{
		Kind: kind, Record: record, EventTime: eventTime,
		MayOmitFields: c.users != nil && kind == userreplica.KindUpsert,
	})
	if err == nil {
		return nil
	}

	if limited, ok := rateLimit(err); ok {
		slog.WarnContext(ctx, "reading the full user for the replica is rate limited, this event will be retried after the wait",
			"event_id", event.ID,
			"retry_after", limited.RetryAfter,
		)
		return err
	}

	var validation errs.Validation
	if errors.As(err, &validation) {
		slog.WarnContext(ctx, "skipping an invalid Auth0 event for the replica",
			"error", err,
			"event_id", event.ID,
		)
		return nil
	}

	if userreplica.Unavailable(err) {
		slog.ErrorContext(ctx, "the replica database is unavailable, reconnecting to retry the event",
			"error", err,
			"event_id", event.ID,
			"event_type", event.Type,
		)
		return err
	}

	var unavailable errs.ServiceUnavailable
	if errors.As(err, &unavailable) {
		slog.ErrorContext(ctx, "Auth0 could not serve the full user for the replica, reconnecting to retry the event",
			"error", err,
			"event_id", event.ID,
			"event_type", event.Type,
		)
		return err
	}

	if c.replicaAttempts.exhausted(message.Offset) {
		slog.ErrorContext(ctx, "giving up applying an event to the replica, moving past it",
			"error", err,
			"event_id", event.ID,
			"attempts", maxEventAttempts,
		)
		// Provisioning can still fail on this event and replay it. The replica
		// remembers giving up on it and does not start blocking it again.
		return nil
	}

	slog.ErrorContext(ctx, "applying an event to the replica failed, reconnecting to retry the event",
		"error", err,
		"event_id", event.ID,
		"attempt", c.replicaAttempts.count,
	)
	return err
}

// applyChange applies one change to the replica. When the event's record may
// omit fields the user has, or has the same updated_at as a different stored
// state, the user's full record is read from Auth0 and applied in its place. A
// user Auth0 no longer has is left as stored, because the deletion is reported
// by its own event.
func (c *Consumer) applyChange(ctx context.Context, event Event, change userreplica.Change) error {
	err := c.applyWithTimeout(ctx, change)
	if !errors.Is(err, userreplica.ErrPartialRecord) && !errors.Is(err, userreplica.ErrAmbiguousOrder) {
		return err
	}
	reason := err

	var user struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal(change.Record, &user); err != nil {
		return errs.NewValidation("user record is not valid")
	}
	full, err := c.users.ReadUserRecord(ctx, user.UserID)
	var notFound errs.NotFound
	if errors.As(err, &notFound) {
		slog.InfoContext(ctx, "skipping an Auth0 event that needs the full user, because the user no longer exists",
			"reason", reason,
			"event_id", event.ID,
			"user_id", redaction.Redact(user.UserID),
		)
		return nil
	}
	if err != nil {
		return err
	}

	slog.DebugContext(ctx, "applying the full user in place of an Auth0 event",
		"reason", reason,
		"event_id", event.ID,
		"user_id", redaction.Redact(user.UserID),
	)
	change.Record, change.MayOmitFields = full, false
	return c.applyWithTimeout(ctx, change)
}

func (c *Consumer) applyWithTimeout(ctx context.Context, change userreplica.Change) error {
	ctx, cancel := context.WithTimeout(ctx, c.applyTimeout)
	defer cancel()
	return c.replica.Apply(ctx, change)
}

// restartFromReplayWindow drops the stored offset so the next connection falls
// back to the replay window. It reports whether the offset is actually gone —
// a caller that gets false must back off rather than reconnect onto it again.
func (c *Consumer) restartFromReplayWindow(ctx context.Context) bool {
	if err := c.offsets.Clear(ctx); err != nil {
		// The bookkeeping is left standing on purpose. It is what makes the
		// next failed connection ask for the clear again, instead of waiting
		// out another full count with the dead offset still stored.
		slog.ErrorContext(ctx, "could not clear the unusable events offset", "error", err)
		return false
	}

	c.replicaAttempts = attempts{}
	c.provisionAttempts = attempts{}
	c.forgetBarrenOffset()
	return true
}

// barren records a connection that failed, and reports whether this offset has
// now failed that way often enough to be treated as unusable.
func (c *Consumer) barren(from string, madeProgress bool) bool {
	if from == "" || madeProgress {
		// Nothing to hold against the offset: either the consumer is already
		// on the replay window, or the stream did deliver from it.
		c.forgetBarrenOffset()
		return false
	}

	if c.barrenOffset != from {
		c.barrenOffset = from
		c.barrenRuns = 0
	}
	c.barrenRuns++

	return c.barrenRuns >= maxBarrenReconnects
}

func (c *Consumer) forgetBarrenOffset() {
	c.barrenOffset = ""
	c.barrenRuns = 0
}

func (c *Consumer) forgetReplayedOffset() {
	c.replayedOffset = ""
	c.replayedAt = time.Time{}
	c.atReplayedOffset = false
}

// rateLimit returns the rate-limit error carried by err, if it carries one.
func rateLimit(err error) (errs.RateLimited, bool) {
	var limited errs.RateLimited
	return limited, errors.As(err, &limited)
}

// refused reports whether Auth0 turned the subscription away before it read
// the offset, which is a grant or capacity problem rather than a stream one.
func refused(err error) bool {
	var (
		forbidden    errs.Forbidden
		unauthorized errs.Unauthorized
	)
	return errors.As(err, &forbidden) || errors.As(err, &unauthorized)
}

// recordAdvance marks the position as having moved.
func (c *Consumer) recordAdvance() {
	c.lastAdvance.Store(c.now().UnixNano())
}

// offsetAge is the time since the offset last moved.
//
// Measured on the local clock and updated by every message, offset-only
// markers included, rather than from an event's own `time` field: those
// markers carry no event and are precisely what keeps a quiet stream's
// position fresh, so an event-time derivation would climb on a perfectly
// healthy idle consumer and spike again through an ordinary replay.
func (c *Consumer) offsetAge() time.Duration {
	return c.now().Sub(time.Unix(0, c.lastAdvance.Load()))
}

// reportOffsetAge emits the stall signal until ctx ends.
//
// Leadership and connection state already show a consumer that has fallen
// over. This is the one that separates a connected-but-stalled reader from a
// quiet stream, which look identical on every other signal.
func (c *Consumer) reportOffsetAge(ctx context.Context) {
	ticker := time.NewTicker(offsetAgeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			slog.InfoContext(ctx, "provisioning offset age",
				"metric", "provisioning_offset_age",
				"age_seconds", int64(c.offsetAge().Seconds()),
			)
		}
	}
}

// advance persists the offset and records that the position moved.
func (c *Consumer) advance(ctx context.Context, offset string) error {
	if err := c.offsets.Save(ctx, offset); err != nil {
		return err
	}
	// Only a position saved after standing on the held offset proves the
	// frame behind it was passed. Merely saving a different offset does not:
	// a replay, or a connection resumed from an earlier position, saves
	// offsets before it on the way to meeting the same failure again.
	if c.replayedOffset != "" && offset != "" {
		switch {
		case offset == c.replayedOffset:
			c.atReplayedOffset = true
		case c.atReplayedOffset:
			c.forgetReplayedOffset()
		}
	}
	c.recordAdvance()
	return nil
}

// attempts counts the failures of the event being retried, identified by its
// offset, and remembers the events already given up on.
//
// Delivery is at-least-once, so a reconnect can replay an event that was given
// up on ahead of the one now failing. Were it counted again it would take over
// the count, and two bad events in a row would keep resetting each other and
// block the stream. The set only grows by events that were dropped, and is
// cleared by a restart from the replay window.
type attempts struct {
	offset    string
	count     int
	abandoned map[string]struct{}
}

// exhausted records a failure at this offset, and reports whether it has now
// failed too many times to keep blocking the stream on it. Once it has, every
// later failure at the offset reports the same without disturbing the count.
func (a *attempts) exhausted(offset string) bool {
	if _, ok := a.abandoned[offset]; ok {
		return true
	}
	if a.offset != offset {
		a.offset = offset
		a.count = 0
	}
	a.count++
	if a.count < maxEventAttempts {
		return false
	}
	if a.abandoned == nil {
		a.abandoned = map[string]struct{}{}
	}
	a.abandoned[offset] = struct{}{}
	a.forget()
	return true
}

// forget stops counting the event being retried. It does not touch the stored
// offset — clearing that is OffsetStore.Clear.
func (a *attempts) forget() {
	a.offset, a.count = "", 0
}

// count emits the delivery trace.
//
// A stream that has stopped delivering is otherwise indistinguishable from a
// quiet one, so received and processed counts are what make silence readable.
func (c *Consumer) count(ctx context.Context, event Event, userID, outcome string) {
	slog.InfoContext(ctx, "provisioning event delivery",
		"metric", "provisioning_event",
		"event_id", event.ID,
		"event_type", event.Type,
		"user_id", redaction.Redact(userID),
		"outcome", outcome,
	)
}

// topLevelKeys returns the top-level keys of a JSON object, or nil when the
// payload is not one. It makes a field-path mismatch visible without logging
// any of the user data the payload carries.
func topLevelKeys(body []byte) []string {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil {
		return nil
	}

	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	return keys
}

// payloadFlag renders a nullable payload flag so an absent field reads as
// absent rather than as false. Telling those two apart is what says whether
// the assumed field path is the right one.
func payloadFlag(value *bool) string {
	if value == nil {
		return "absent"
	}
	return strconv.FormatBool(*value)
}

func (c *Consumer) nextBackoff(current time.Duration) time.Duration {
	doubled := current * 2
	if doubled > c.maxBackoff {
		return c.maxBackoff
	}
	return doubled
}

// sleep waits for d, reporting false when the context ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
