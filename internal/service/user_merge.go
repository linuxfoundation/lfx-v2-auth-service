// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/api"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// userMergeTimeout bounds the database work of one merge notification.
// Notifications on a pod are handled one at a time, so a database that stops
// answering must not hold the ones queued behind it.
const userMergeTimeout = 5 * time.Second

// NotifyUserMerge handles lfx.auth-service.user_merge.notify: the merge
// processor tells the service that one account is being merged into another.
//
// In fyi mode it only marks the merged-away account, so that when Auth0 reports
// the account's deletion it is published as user_merged rather than
// user_deleted. It verifies no token: the calling service is trusted.
func (m *messageHandlerOrchestrator) NotifyUserMerge(ctx context.Context, msg port.TransportMessenger) ([]byte, error) {
	reply := func(response api.UserMergeNotifyResponse) ([]byte, error) {
		body, err := json.Marshal(response)
		if err != nil {
			return json.Marshal(api.UserMergeNotifyResponse{Error: api.ErrMergeUnavailable})
		}
		return body, nil
	}

	var request api.UserMergeNotifyRequest
	if err := json.Unmarshal(msg.Data(), &request); err != nil ||
		request.Op != api.MergeOpFYI ||
		strings.TrimSpace(request.FromUserID) == "" ||
		strings.TrimSpace(request.ToUserID) == "" ||
		request.FromUserID == request.ToUserID {
		slog.InfoContext(ctx, "user merge notification", "outcome", "invalid")
		return reply(api.UserMergeNotifyResponse{Error: api.ErrInvalidRequest})
	}

	if m.userMergeNotifier == nil {
		slog.WarnContext(ctx, "user merge notification", "outcome", "unavailable", "reason", "no user replica")
		return reply(api.UserMergeNotifyResponse{Error: api.ErrMergeUnavailable})
	}

	markCtx, cancel := context.WithTimeout(ctx, m.userMergeTimeout)
	defer cancel()
	if err := m.userMergeNotifier.MarkMerge(markCtx, request.FromUserID, request.ToUserID); err != nil {
		var notFound errs.NotFound
		if errors.As(err, &notFound) {
			slog.InfoContext(ctx, "user merge notification",
				"outcome", "not_found",
				"from_user_id", redaction.Redact(request.FromUserID),
			)
			return reply(api.UserMergeNotifyResponse{Error: api.ErrUserNotFound})
		}
		var validation errs.Validation
		if errors.As(err, &validation) {
			slog.InfoContext(ctx, "user merge notification",
				"outcome", "invalid",
				"from_user_id", redaction.Redact(request.FromUserID),
				"to_user_id", redaction.Redact(request.ToUserID),
			)
			return reply(api.UserMergeNotifyResponse{Error: api.ErrInvalidRequest})
		}
		slog.ErrorContext(ctx, "user merge notification", "outcome", "unavailable", "error", err)
		return reply(api.UserMergeNotifyResponse{Error: api.ErrMergeUnavailable})
	}

	slog.InfoContext(ctx, "user merge notification",
		"outcome", "recorded",
		"from_user_id", redaction.Redact(request.FromUserID),
		"to_user_id", redaction.Redact(request.ToUserID),
	)
	return reply(api.UserMergeNotifyResponse{Success: true})
}
