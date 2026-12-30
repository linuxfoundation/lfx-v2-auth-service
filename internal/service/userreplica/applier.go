// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

// Package userreplica keeps a Postgres copy of every Auth0 user and turns the
// changes between stored and incoming records into identity events.
//
// Auth0 stays the source of truth. A change is applied and its identity events
// are written to the outbox in one transaction, so an event is never published
// for a change that was not stored, or lost for one that was.
package userreplica

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres/sqlcgen"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// TombstoneRetention is how long a deletion tombstone is kept. Auth0's log
// retention is at most 30 days, so a late event cannot outlive its tombstone.
const TombstoneRetention = 60 * 24 * time.Hour

// Unavailable reports whether Apply failed because the database could not serve
// it, rather than because of the change itself. The same change can succeed
// once the database is back, so a caller should wait for it and not drop it.
func Unavailable(err error) bool {
	// A failed connection attempt wraps the server's own error, such as a
	// rejected password after a rotation, so it is checked first.
	var connectErr *pgconn.ConnectError
	if errors.As(err, &connectErr) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "25006", // a demoted primary, which accepts connections but no writes
			"42501": // a missing permission, which fails every change until restored
			return true
		}
		switch pgErr.Code[:min(2, len(pgErr.Code))] {
		case "08", // connection exception
			"40", // transaction rollback, such as a deadlock
			"53", // insufficient resources
			"57", // operator intervention, such as a shutdown
			"58": // system error
			return true
		}
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) ||
		pgconn.SafeToRetry(err)
}

// Kind is the type of change an Auth0 event reports.
type Kind string

const (
	// KindUpsert is a user.created or user.updated event, or a backfilled
	// record.
	KindUpsert Kind = "upsert"
	// KindDelete is a user.deleted event.
	KindDelete Kind = "delete"
)

// Change is one Auth0 change to apply.
type Change struct {
	Kind Kind
	// Record is the Auth0 user record carried by the event.
	Record json.RawMessage
	// EventTime is the event's own time, used when the record carries no
	// updated_at or deleted_at.
	EventTime time.Time
	// Silent suppresses the events for a user that has no row yet. The
	// backfill sets it; stream events never do.
	Silent bool
	// MayOmitFields marks a record that can lack fields the user still has.
	// Auth0 does not put every field on every event. In a record read from the
	// identity provider, a missing field is one the user does not have.
	//
	// Such a record also comes with no order of its own: when it has the same
	// updated_at as the stored user but a different state, either can be newer.
	MayOmitFields bool
	// KeepSameTime leaves the stored user alone when the record has the same
	// updated_at but a different state. The backfill sets it: a page of users
	// can be read before a live event is stored and applied after it. If the
	// backfilled state is the newer one, its own event still brings it.
	KeepSameTime bool
}

// ErrPartialRecord reports that a change marked MayOmitFields lacks a field the
// user may still have. Nothing was applied: whether the user has the field or
// it was only left out cannot be told from the record, so the caller applies
// the user's full record instead.
var ErrPartialRecord = errors.New("user record may omit fields the user has")

// ErrAmbiguousOrder reports that a change marked MayOmitFields has the same
// updated_at as the stored user but a different state. Nothing was applied:
// applying the older of the two would undo the newer one and publish the
// reverse of its events, so the caller applies the user's full record instead.
var ErrAmbiguousOrder = errors.New("user record differs from a stored user with the same updated_at")

// DB runs queries and begins transactions; a pgxpool.Pool satisfies it.
type DB interface {
	sqlcgen.DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Applier applies Auth0 changes to the replica.
type Applier struct {
	db  DB
	now func() time.Time
	// anyBaseAccount treats every record with a username as a base account,
	// for identity providers whose subjects do not carry the auth0| prefix.
	anyBaseAccount bool
}

// ApplierOption configures an Applier.
type ApplierOption func(*Applier)

// WithAnyBaseAccount treats every record that has a username as a base
// account. It is for local development against an identity provider other
// than Auth0.
func WithAnyBaseAccount() ApplierOption {
	return func(a *Applier) { a.anyBaseAccount = true }
}

// NewApplier creates an Applier.
func NewApplier(db DB, opts ...ApplierOption) *Applier {
	a := &Applier{db: db, now: time.Now}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Apply applies one change and writes the resulting identity events to the
// outbox. It is idempotent: a change already reflected in the stored row
// produces no events.
func (a *Applier) Apply(ctx context.Context, change Change) error {
	// Done before anything reads the record, so that what is compared is what
	// is stored.
	record, err := stripNUL(change.Record)
	if err != nil {
		return errs.NewValidation("user record is not valid")
	}
	change.Record = record

	parse := parseSnapshot
	if change.Kind == KindDelete {
		parse = parseDeletion
	}
	incoming, err := parse(change.Record)
	if err != nil {
		return errs.NewValidation("user record is not valid")
	}
	incoming.anyBase = a.anyBaseAccount
	if incoming.Sub == "" {
		return errs.NewValidation("user record carries no user_id")
	}

	tx, err := a.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replica transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	queries := sqlcgen.New(tx)
	if err := queries.LockUser(ctx, incoming.Sub); err != nil {
		return fmt.Errorf("lock user: %w", err)
	}

	var applyErr error
	switch change.Kind {
	case KindUpsert:
		applyErr = a.upsert(ctx, queries, change, incoming)
	case KindDelete:
		applyErr = a.delete(ctx, queries, change, incoming)
	default:
		return errs.NewValidation("unknown change kind")
	}
	if applyErr != nil {
		return applyErr
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit replica transaction: %w", err)
	}
	return nil
}

// parseStored reads a record from the replica, applying the applier's own rule
// for what counts as a base account.
func (a *Applier) parseStored(record json.RawMessage) (snapshot, error) {
	stored, err := parseSnapshot(record)
	stored.anyBase = a.anyBaseAccount
	return stored, err
}

func (a *Applier) upsert(ctx context.Context, queries *sqlcgen.Queries, change Change, incoming snapshot) error {
	// Any other time can be later than the record's own, which would make an old
	// record look newer than the stored user.
	noTime := change.MayOmitFields && incoming.UpdatedAt.IsZero()
	updatedAt := firstTime(incoming.UpdatedAt, change.EventTime, a.now())

	stored, err := queries.GetUserForUpdate(ctx, incoming.Sub)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read stored user: %w", err)
	}

	if found && stored.DeletedAt.Valid {
		slog.DebugContext(ctx, "ignoring an event for a deleted user")
		return nil
	}
	if noTime {
		return ErrPartialRecord
	}
	if found && updatedAt.Before(stored.UpdatedAt.Time) {
		slog.DebugContext(ctx, "ignoring an event older than the stored user")
		return nil
	}

	if change.MayOmitFields {
		partial, err := omitsFields(stored.UserData, change.Record)
		if err != nil {
			return err
		}
		if partial {
			return ErrPartialRecord
		}
	}

	record, err := sanitize(change.Record)
	if err != nil {
		return errs.NewValidation("user record is not valid")
	}

	previous := snapshot{Profile: map[string]string{}}
	if found {
		known, parseErr := a.parseStored(stored.UserData)
		if parseErr != nil {
			return fmt.Errorf("read stored user record: %w", parseErr)
		}
		if updatedAt.Equal(stored.UpdatedAt.Time) && !sameState(known, incoming) {
			switch {
			case change.MayOmitFields:
				return ErrAmbiguousOrder
			case change.KeepSameTime:
				slog.DebugContext(ctx, "keeping the stored user over a different one with the same updated_at")
				return nil
			}
		}
		// Nothing was announced for a user stored without an LFID, so all of
		// its state is new to consumers.
		if known.hasLFID() {
			previous = known
		}
		err = queries.UpdateUser(ctx, sqlcgen.UpdateUserParams{
			Sub: incoming.Sub, UpdatedAt: timestamp(updatedAt), UserData: record,
		})
	} else {
		err = queries.InsertUser(ctx, sqlcgen.InsertUserParams{
			Sub: incoming.Sub, UpdatedAt: timestamp(updatedAt), UserData: record,
		})
	}
	if err != nil {
		return fmt.Errorf("write user: %w", err)
	}

	if !found && change.Silent {
		return nil
	}
	if incoming.missingLFID() {
		slog.WarnContext(ctx, "a base account has no username, no identity events are published for it",
			"user_id", redaction.Redact(incoming.Sub),
		)
		return nil
	}
	if !incoming.hasLFID() {
		return nil
	}
	return a.enqueue(ctx, queries, incoming.Sub, incoming.Username, updatedAt, diff(previous, incoming))
}

func (a *Applier) delete(ctx context.Context, queries *sqlcgen.Queries, change Change, incoming snapshot) error {
	deletedAt := firstTime(incoming.DeletedAt, change.EventTime, a.now())

	stored, err := queries.GetUserForUpdate(ctx, incoming.Sub)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := queries.InsertTombstone(ctx, sqlcgen.InsertTombstoneParams{
			Sub: incoming.Sub, UpdatedAt: timestamp(deletedAt),
		}); err != nil {
			return fmt.Errorf("write tombstone: %w", err)
		}
		// The tombstone keeps the backfill from ever storing this user, so the
		// deletion is announced from the event's own record.
		if !incoming.hasLFID() {
			return nil
		}
		return a.enqueue(ctx, queries, incoming.Sub, incoming.Username, deletedAt, []pendingEvent{{Name: eventUserDeleted}})
	}
	if err != nil {
		return fmt.Errorf("read stored user: %w", err)
	}
	if stored.DeletedAt.Valid {
		return nil
	}

	previous, err := a.parseStored(stored.UserData)
	if err != nil {
		return fmt.Errorf("read stored user record: %w", err)
	}

	var survivor snapshot
	merged := false
	if stored.MergeInProgress && stored.MergedIntoSub.Valid {
		// Each row is locked so the merge event is queued after any update to
		// the survivor that is still committing.
		survivor, merged, err = a.survivor(ctx, queries.GetUserForUpdate, incoming.Sub, stored.MergedIntoSub.String)
		if err != nil {
			return err
		}
		if !merged {
			slog.WarnContext(ctx, "a merge has no surviving user left, recording the merged user as deleted",
				"user_id", redaction.Redact(incoming.Sub),
				"merged_into_user_id", redaction.Redact(stored.MergedIntoSub.String),
			)
		}
	}

	var event *pendingEvent
	switch {
	case !previous.hasLFID():
	case !merged:
		event = &pendingEvent{Name: eventUserDeleted}
	case survivor.hasLFID():
		event = &pendingEvent{Name: eventUserMerged, Data: map[string]any{
			"merged_user": map[string]any{"sub": previous.Sub, "username": previous.Username},
		}}
	default:
		slog.WarnContext(ctx, "the surviving user of a merge has no LFID, no identity event is published for the merge",
			"user_id", redaction.Redact(survivor.Sub),
		)
	}

	if merged {
		err = queries.TombstoneMergedUser(ctx, sqlcgen.TombstoneMergedUserParams{
			Sub:            incoming.Sub,
			DeletedAt:      timestamp(deletedAt),
			MergedIntoSub:  pgtype.Text{String: survivor.Sub, Valid: true},
			MergedUsername: pgtype.Text{String: previous.Username, Valid: previous.Username != ""},
		})
	} else {
		err = queries.TombstoneUser(ctx, sqlcgen.TombstoneUserParams{
			Sub: incoming.Sub, DeletedAt: timestamp(deletedAt),
		})
	}
	if err != nil {
		return fmt.Errorf("write tombstone: %w", err)
	}

	if event == nil {
		return nil
	}
	if merged {
		return a.enqueue(ctx, queries, survivor.Sub, survivor.Username, deletedAt, []pendingEvent{*event})
	}
	return a.enqueue(ctx, queries, previous.Sub, previous.Username, deletedAt, []pendingEvent{*event})
}

// survivor returns the live account that the account from was merged into. The
// event's envelope names it. An account that was itself merged away since is
// followed to the account it was merged into. It reports false when no live
// account is left: the last one was deleted, its tombstone was purged, or the
// accounts were merged into each other. MarkMerge only accepts a survivor the
// replica holds, so a missing one is never merely late.
//
// get reads a row by subject, with or without locking it.
func (a *Applier) survivor(ctx context.Context, get func(context.Context, string) (sqlcgen.UserReplica, error), from, into string) (snapshot, bool, error) {
	seen := map[string]bool{from: true}
	sub := into
	for !seen[sub] {
		seen[sub] = true
		row, err := get(ctx, sub)
		if errors.Is(err, pgx.ErrNoRows) {
			return snapshot{}, false, nil
		}
		if err != nil {
			return snapshot{}, false, fmt.Errorf("read the surviving user of a merge: %w", err)
		}
		if !row.DeletedAt.Valid {
			survivor, err := a.parseStored(row.UserData)
			if err != nil {
				return snapshot{}, false, fmt.Errorf("read the surviving user record: %w", err)
			}
			survivor.Sub = row.Sub
			return survivor, true, nil
		}
		if !row.MergedIntoSub.Valid {
			return snapshot{}, false, nil
		}
		sub = row.MergedIntoSub.String
	}
	return snapshot{}, false, nil
}

func (a *Applier) enqueue(ctx context.Context, queries *sqlcgen.Queries, sub, username string, occurredAt time.Time, events []pendingEvent) error {
	for _, event := range events {
		payload, err := event.marshal(sub, username, occurredAt)
		if err != nil {
			return fmt.Errorf("encode identity event: %w", err)
		}
		if err := queries.InsertOutboxEvent(ctx, sqlcgen.InsertOutboxEventParams{
			ID:      pgtype.UUID{Bytes: uuid.New(), Valid: true},
			Subject: SubjectPrefix + event.Name,
			Payload: payload,
		}); err != nil {
			return fmt.Errorf("write identity event: %w", err)
		}
	}
	return nil
}

// MarkMerge records that the account is being merged into another, so the
// user.deleted that follows is reported as user_merged. It does not change the
// user in Auth0.
func (a *Applier) MarkMerge(ctx context.Context, from, into string) error {
	if from == "" || into == "" || from == into {
		return errs.NewValidation("a merge needs two different user IDs")
	}
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin merge transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Both accounts stay locked until the mark commits, so neither can be
	// deleted between the check and the mark. The locks are taken in a fixed
	// order so that two notifications naming the same accounts cannot deadlock.
	queries := sqlcgen.New(tx)
	for _, sub := range []string{min(from, into), max(from, into)} {
		if err := queries.LockUser(ctx, sub); err != nil {
			return fmt.Errorf("lock user to merge: %w", err)
		}
	}
	for _, sub := range []string{from, into} {
		if err := a.requireLiveBaseAccount(ctx, queries, sub); err != nil {
			return err
		}
	}
	rows, err := queries.MarkMergeInProgress(ctx, sqlcgen.MarkMergeInProgressParams{
		Sub: from, MergedIntoSub: pgtype.Text{String: into, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("mark merge in progress: %w", err)
	}
	if rows == 0 {
		return errs.NewNotFound("user to merge was not found")
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit merge transaction: %w", err)
	}
	return nil
}

// requireLiveBaseAccount fails unless the replica holds a live base account
// with an LFID for the subject, which is what a merge event can name.
func (a *Applier) requireLiveBaseAccount(ctx context.Context, queries *sqlcgen.Queries, sub string) error {
	row, err := queries.GetUser(ctx, sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return errs.NewNotFound("user to merge was not found")
	}
	if err != nil {
		return fmt.Errorf("read user to merge: %w", err)
	}
	if row.DeletedAt.Valid || row.UserData == nil {
		return errs.NewNotFound("user to merge was not found")
	}
	user, err := a.parseStored(row.UserData)
	if err != nil {
		return fmt.Errorf("read user record to merge: %w", err)
	}
	if !user.hasLFID() {
		return errs.NewValidation("user to merge is not an account with an LFID")
	}
	return nil
}

func timestamp(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}

func firstTime(times ...time.Time) time.Time {
	for _, t := range times {
		if !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Time{}
}

// SubByUsername returns the subject of the live account with the username, or,
// for the username of an account that was merged away, the subject of the live
// account it was merged into. It reports false when the replica holds neither.
func (a *Applier) SubByUsername(ctx context.Context, username string) (string, bool, error) {
	params := sqlcgen.FindUserByUsernameParams{Username: username}
	if !a.anyBaseAccount {
		params.SubPrefix = authSubPrefix
		params.Connection = constants.DatabaseConnection
	}
	queries := sqlcgen.New(a.db)
	row, err := queries.FindUserByUsername(ctx, params)
	if err == nil {
		return row.Sub, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, fmt.Errorf("find user by username: %w", err)
	}

	merged, err := queries.ResolveMergedUsername(ctx, pgtype.Text{String: username, Valid: true})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("find merged user by username: %w", err)
	}
	survivor, found, err := a.survivor(ctx, queries.GetUser, "", merged.String)
	if err != nil || !found {
		return "", false, err
	}
	return survivor.Sub, true, nil
}
