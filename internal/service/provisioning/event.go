// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package provisioning

import (
	"encoding/json"
	"strings"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// Event is one Auth0 event.
//
// The payload is Auth0's, not ours, and the field paths below are recorded from
// the event-type documentation rather than from a captured event. The consumer
// therefore logs the shape of each message on arrival: the first real event is
// what confirms these paths, and a mismatch shows up as visible data rather
// than as a silently empty struct.
type Event struct {
	ID   string          `json:"id"`
	Type string          `json:"type"`
	Time string          `json:"time"`
	Data json.RawMessage `json:"data"`
}

// EventUser is the user record carried on an event.
type EventUser struct {
	UserID        string          `json:"user_id"`
	Username      string          `json:"username"`
	Email         string          `json:"email"`
	EmailVerified *bool           `json:"email_verified"`
	Name          string          `json:"name"`
	AppMetadata   *EventMetadata  `json:"app_metadata"`
	Identities    []EventIdentity `json:"identities"`
}

// EventMetadata is the subset of `app_metadata` the gate reads.
type EventMetadata struct {
	CDPUUID string `json:"cdp_uuid"`

	// EmailVerifiedAnnouncedAt is set once the user_email_verified event has
	// been published for the user.
	EmailVerifiedAnnouncedAt string `json:"email_verified_announced_at"`
}

// EventIdentity is one identity on the event's user record.
type EventIdentity struct {
	Connection string `json:"connection"`
	Provider   string `json:"provider"`
}

// Event types this handler acts on. There is no `user.verified` type — the
// verification click surfaces as a `user.updated`, which is the assumption the
// delivery logging exists to confirm.
const (
	EventTypeUserUpdated = "user.updated"
	EventTypeUserCreated = "user.created"
	EventTypeUserDeleted = "user.deleted"
)

// streamMessage is the envelope the events stream wraps each event in. The
// offset is duplicated here and in the SSE `id` field; the consumer tracks the
// `id`, so only the event is read back out.
type streamMessage struct {
	Event json.RawMessage `json:"event"`
}

// ParseStreamMessage decodes one `data:` payload from the events stream.
//
// A message that carries no event envelope is treated as the bare event. That
// tolerance exists because the exact shape has not been confirmed against a
// live tenant.
func ParseStreamMessage(raw []byte) (Event, EventUser, error) {
	return ParseEvent(unwrapStreamMessage(raw))
}

// ParseEvent decodes an Auth0 event body, including the typed user record the
// provisioning flow reads.
//
// A parse failure is permanent: the same bytes will not parse on a retry, so
// the caller advances past the message rather than reconnecting onto it.
func ParseEvent(raw []byte) (Event, EventUser, error) {
	event, record, err := splitEvent(raw)
	if err != nil {
		return event, EventUser{}, err
	}
	user, err := decodeEventUser(record)
	return event, user, err
}

// unwrapStreamMessage returns the event inside the stream envelope, or the
// payload itself when it carries no envelope.
func unwrapStreamMessage(raw []byte) []byte {
	var message streamMessage
	if err := json.Unmarshal(raw, &message); err == nil && len(message.Event) > 0 {
		return message.Event
	}
	return raw
}

// parseStreamRecord decodes a stream payload into its event and the raw user
// record, without reading any field of the record beyond its user_id. The user
// replica stores the record whole, so what only provisioning reads must not
// decide whether the replica sees an event.
func parseStreamRecord(raw []byte) (Event, json.RawMessage, error) {
	return splitEvent(unwrapStreamMessage(raw))
}

// splitEvent decodes an event body and locates its user record, which Auth0
// nests under `object` or `user` or inlines directly in `data`. The record
// must carry a user_id.
func splitEvent(raw []byte) (Event, json.RawMessage, error) {
	var event Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return Event{}, nil, errs.NewValidation("event payload is not valid JSON")
	}

	if len(event.Data) == 0 {
		return event, nil, errs.NewValidation("event payload carries no data")
	}

	var nested struct {
		Object json.RawMessage `json:"object"`
		User   json.RawMessage `json:"user"`
	}
	if err := json.Unmarshal(event.Data, &nested); err != nil {
		return event, nil, errs.NewValidation("event data is not a JSON object")
	}

	record := event.Data
	for _, candidate := range []json.RawMessage{nested.Object, nested.User} {
		if hasUserID(candidate) {
			record = candidate
			break
		}
	}
	if !hasUserID(record) {
		return event, nil, errs.NewValidation("event data carries no user_id")
	}
	return event, record, nil
}

// hasUserID reports whether the JSON object carries a non-blank user_id.
func hasUserID(record json.RawMessage) bool {
	var probe struct {
		UserID string `json:"user_id"`
	}
	return len(record) > 0 && json.Unmarshal(record, &probe) == nil && strings.TrimSpace(probe.UserID) != ""
}

// decodeEventUser reads the fields the provisioning flow needs from a user
// record. It fails when one of them has an unexpected type.
func decodeEventUser(record json.RawMessage) (EventUser, error) {
	var user EventUser
	if err := json.Unmarshal(record, &user); err != nil {
		return EventUser{}, errs.NewValidation("event user record does not match the expected shape")
	}
	return user, nil
}

// ToRequest maps an event's user record onto a provisioning request.
func (u EventUser) ToRequest() Request {
	storedUUID := ""
	announcedAt := ""
	if u.AppMetadata != nil {
		storedUUID = u.AppMetadata.CDPUUID
		announcedAt = u.AppMetadata.EmailVerifiedAnnouncedAt
	}

	return Request{
		UserID:              u.UserID,
		Username:            u.Username,
		Email:               u.Email,
		EmailVerified:       u.EmailVerified,
		StoredCDPUUID:       storedUUID,
		AnnouncedAt:         announcedAt,
		HasDatabaseIdentity: u.hasDatabaseIdentity(),
		DisplayName:         u.Name,
	}
}

// hasDatabaseIdentity reports whether the user holds an identity on the Auth0
// database connection.
//
// A user record with no identities at all is treated as a database user when
// its id carries the `auth0|` prefix, since some event payloads omit the
// identity list.
func (u EventUser) hasDatabaseIdentity() bool {
	for _, identity := range u.Identities {
		if identity.Connection == constants.DatabaseConnection {
			return true
		}
	}
	if len(u.Identities) == 0 {
		return strings.HasPrefix(u.UserID, "auth0|")
	}
	return false
}
