// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package api

// Merge notification modes. The processor that merges accounts names the mode
// it expects the auth service to act in.
const (
	// MergeOpFYI tells the service that a merge is under way and leaves the
	// merge itself to the caller. The service marks the merged-away account,
	// so the account's deletion is reported as a merge.
	MergeOpFYI = "fyi"
)

// Error strings of the merge notification subject.
const (
	// ErrMergeUnavailable is the reply when the service holds no user replica
	// or the notification could not be recorded.
	ErrMergeUnavailable = "user merge notification is unavailable"
)

// UserMergeNotifyRequest is the request of lfx.auth-service.user_merge.notify.
type UserMergeNotifyRequest struct {
	// Op is the mode. Only MergeOpFYI is supported.
	Op string `json:"op"`
	// FromUserID is the id of the account that is merged away.
	FromUserID string `json:"from_user_id"`
	// ToUserID is the id of the surviving account.
	ToUserID string `json:"to_user_id"`
}

// UserMergeNotifyResponse is the reply of lfx.auth-service.user_merge.notify.
type UserMergeNotifyResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}
