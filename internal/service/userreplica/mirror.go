// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// changeApplier applies one change to the replica; an Applier satisfies it.
type changeApplier interface {
	Apply(ctx context.Context, change Change) error
}

// Mirror wraps a user repository whose backend has no event stream, such as
// the local-development identity provider, and applies every user read or
// changed through it to the replica as an Auth0-shaped record. A failure to
// replicate is logged and never fails the request.
//
// Every record is stamped with the time just before it was read, and every
// change is followed by a read. A read that began before a change therefore
// never replaces the record that change produced, however late it is applied.
type Mirror struct {
	port.UserReaderWriter
	applier changeApplier
	now     func() time.Time
}

// NewMirror creates a Mirror.
func NewMirror(inner port.UserReaderWriter, applier *Applier) *Mirror {
	return &Mirror{UserReaderWriter: inner, applier: applier, now: time.Now}
}

// GetUser reads a user and replicates it.
func (m *Mirror) GetUser(ctx context.Context, user *model.User) (*model.User, error) {
	readAt := m.now()
	result, err := m.UserReaderWriter.GetUser(ctx, user)
	if err == nil {
		m.mirror(ctx, result, readAt)
	}
	return result, err
}

// SearchUser finds a user and replicates it.
func (m *Mirror) SearchUser(ctx context.Context, user *model.User, criteria string) (*model.User, error) {
	readAt := m.now()
	result, err := m.UserReaderWriter.SearchUser(ctx, user, criteria)
	if err == nil {
		m.mirror(ctx, result, readAt)
	}
	return result, err
}

// UpdateUser updates a user and replicates it.
func (m *Mirror) UpdateUser(ctx context.Context, user *model.User) (*model.User, error) {
	result, err := m.UserReaderWriter.UpdateUser(ctx, user)
	if err == nil && result != nil {
		m.refresh(ctx, &model.User{Username: result.Username, Sub: result.Sub})
	}
	return result, err
}

// LinkIdentity links an identity and replicates the updated user.
func (m *Mirror) LinkIdentity(ctx context.Context, request *model.LinkIdentity) error {
	err := m.UserReaderWriter.LinkIdentity(ctx, request)
	if err == nil && request != nil {
		m.refresh(ctx, &model.User{Sub: request.User.UserID})
	}
	return err
}

// UnlinkIdentity unlinks an identity and replicates the updated user.
func (m *Mirror) UnlinkIdentity(ctx context.Context, request *model.UnlinkIdentity) error {
	err := m.UserReaderWriter.UnlinkIdentity(ctx, request)
	if err == nil && request != nil {
		m.refresh(ctx, &model.User{Sub: request.User.UserID})
	}
	return err
}

// refresh rereads a user that was just changed and replicates it.
func (m *Mirror) refresh(ctx context.Context, user *model.User) {
	if _, err := m.GetUser(ctx, user); err != nil {
		slog.WarnContext(ctx, "could not reread a changed user to replicate it", "error", err)
	}
}

func (m *Mirror) mirror(ctx context.Context, user *model.User, readAt time.Time) {
	record, ok := auth0Record(user, readAt)
	if !ok {
		return
	}
	if err := m.applier.Apply(ctx, Change{Kind: KindUpsert, Record: record}); err != nil {
		slog.WarnContext(ctx, "could not replicate a user", "error", err)
		return
	}
	slog.DebugContext(ctx, "replicated a user", "user_id", redaction.Redact(user.Sub))
}

// auth0Record renders a user as the Auth0 record the replica stores. It
// reports false for a user that has no subject or username.
//
// The primary email is always reported as verified. Authelia stores no
// verification state, and its users cannot change the address themselves:
// whoever administers the local user database sets it. Reporting it as
// unverified would withhold every primary email event from local development.
func auth0Record(user *model.User, readAt time.Time) (json.RawMessage, bool) {
	if user == nil || user.Username == "" {
		return nil, false
	}
	sub := user.Sub
	if sub == "" {
		sub = user.UserID
	}
	if sub == "" {
		return nil, false
	}

	identities := []map[string]any{}
	for _, alternate := range user.AlternateEmails {
		identities = append(identities, map[string]any{
			"connection": constants.EmailConnection,
			"provider":   constants.EmailConnection,
			"user_id":    alternate.Email,
			"profileData": map[string]any{
				"email":          alternate.Email,
				"email_verified": alternate.Verified,
			},
		})
	}
	for _, linked := range user.Identities {
		// Auth0 names a social connection after its provider unless it is
		// configured otherwise, and the local store may hold no connection.
		connection := linked.Connection
		if connection == "" {
			connection = linked.Provider
		}
		identities = append(identities, map[string]any{
			"connection": connection,
			"provider":   linked.Provider,
			"user_id":    linked.IdentityID,
			"isSocial":   linked.IsSocial,
			"profileData": map[string]any{
				"email":          linked.Email,
				"email_verified": linked.EmailVerified,
			},
		})
	}

	record := map[string]any{
		"user_id":        sub,
		"username":       user.Username,
		"email":          user.PrimaryEmail,
		"email_verified": user.PrimaryEmail != "",
		"updated_at":     readAt.UTC().Format(time.RFC3339Nano),
		"identities":     identities,
	}
	if user.UserMetadata != nil {
		record["user_metadata"] = user.UserMetadata
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return nil, false
	}
	return encoded, true
}
