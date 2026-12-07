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

// Mirror wraps a user repository whose backend has no event stream, such as
// the local-development identity provider, and applies every user the wrapped
// repository returns to the replica as an Auth0-shaped record. A failure to
// replicate is logged and never fails the request.
type Mirror struct {
	port.UserReaderWriter
	applier *Applier
}

// NewMirror creates a Mirror.
func NewMirror(inner port.UserReaderWriter, applier *Applier) *Mirror {
	return &Mirror{UserReaderWriter: inner, applier: applier}
}

// GetUser reads a user and replicates it.
func (m *Mirror) GetUser(ctx context.Context, user *model.User) (*model.User, error) {
	result, err := m.UserReaderWriter.GetUser(ctx, user)
	if err == nil {
		m.mirror(ctx, result)
	}
	return result, err
}

// UpdateUser updates a user and replicates it.
func (m *Mirror) UpdateUser(ctx context.Context, user *model.User) (*model.User, error) {
	result, err := m.UserReaderWriter.UpdateUser(ctx, user)
	if err == nil {
		m.mirror(ctx, result)
	}
	return result, err
}

func (m *Mirror) mirror(ctx context.Context, user *model.User) {
	record, ok := auth0Record(user, time.Now())
	if !ok {
		return
	}
	if err := m.applier.Apply(ctx, Change{Kind: KindUpsert, Record: record}); err != nil {
		slog.WarnContext(ctx, "could not replicate a user", "error", err)
	}
	slog.DebugContext(ctx, "replicated a user", "user_id", redaction.Redact(user.Sub))
}

// auth0Record renders a user as the Auth0 record the replica stores. It
// reports false for a user that has no subject or username.
func auth0Record(user *model.User, now time.Time) (json.RawMessage, bool) {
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

	record := map[string]any{
		"user_id":        sub,
		"username":       user.Username,
		"email":          user.PrimaryEmail,
		"email_verified": user.PrimaryEmail != "",
		"updated_at":     now.UTC().Format(time.RFC3339Nano),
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
