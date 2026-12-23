// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// SubjectPrefix is the root of the identity event subjects, documented in
// docs/events/identity.md.
const SubjectPrefix = "lfx-events.identity."

// Identity event names, which are the last token of the subject.
const (
	eventEmailAdded          = "email_added"
	eventMeetingEmailChanged = "meeting_email_changed"
	eventEmailRemoved        = "email_removed"
	eventPrimaryEmailChanged = "primary_email_changed"
	eventIdentityLinked      = "identity_linked"
	eventIdentityUnlinked    = "identity_unlinked"
	eventProfileUpdated      = "profile_updated"
	eventUserMerged          = "user_merged"
	eventUserDeleted         = "user_deleted"
)

// pendingEvent is one identity event waiting to be written to the outbox.
type pendingEvent struct {
	Name string
	Data map[string]any
}

type envelope struct {
	OccurredAt string         `json:"occurred_at"`
	User       envelopeUser   `json:"user"`
	Data       map[string]any `json:"data"`
}

type envelopeUser struct {
	Sub      string `json:"sub"`
	Username string `json:"username"`
}

func (e pendingEvent) marshal(sub, username string, occurredAt time.Time) ([]byte, error) {
	data := e.Data
	if data == nil {
		data = map[string]any{}
	}
	return json.Marshal(envelope{
		OccurredAt: occurredAt.UTC().Format(time.RFC3339),
		User:       envelopeUser{Sub: sub, Username: username},
		Data:       data,
	})
}

// diff returns the identity events that take the stored user to the new one,
// in the order the contract requires: an address is announced before it
// becomes primary, and the primary moves away from an address before that
// address is removed.
func diff(old, updated snapshot) []pendingEvent {
	var events []pendingEvent

	oldLinked, newLinked := old.linkedIdentities(), updated.linkedIdentities()
	for _, key := range sortedKeys(newLinked) {
		if _, ok := oldLinked[key]; !ok {
			events = append(events, identityEvent(eventIdentityLinked, newLinked[key]))
		}
	}
	for _, key := range sortedKeys(oldLinked) {
		if _, ok := newLinked[key]; !ok {
			events = append(events, identityEvent(eventIdentityUnlinked, oldLinked[key]))
		}
	}

	oldEmails, newEmails := old.verifiedEmails(), updated.verifiedEmails()
	for _, key := range sortedKeys(newEmails) {
		if _, ok := oldEmails[key]; !ok {
			events = append(events, pendingEvent{Name: eventEmailAdded, Data: map[string]any{"email": newEmails[key]}})
		}
	}

	oldPrimary, newPrimary := old.primaryEmail(), updated.primaryEmail()
	if newPrimary != "" && !strings.EqualFold(oldPrimary, newPrimary) {
		events = append(events, pendingEvent{
			Name: eventPrimaryEmailChanged,
			Data: map[string]any{"old_email": oldPrimary, "new_email": newPrimary},
		})
	}

	if oldMeeting, newMeeting := old.meetingEmail(), updated.meetingEmail(); !strings.EqualFold(oldMeeting, newMeeting) {
		events = append(events, pendingEvent{
			Name: eventMeetingEmailChanged,
			Data: map[string]any{"old_email": oldMeeting, "new_email": newMeeting},
		})
	}

	for _, key := range sortedKeys(oldEmails) {
		if _, ok := newEmails[key]; !ok {
			events = append(events, pendingEvent{Name: eventEmailRemoved, Data: map[string]any{"email": oldEmails[key]}})
		}
	}

	if changed := changedProfileFields(old, updated); len(changed) > 0 {
		events = append(events, pendingEvent{Name: eventProfileUpdated, Data: map[string]any{"changed_fields": changed}})
	}
	return events
}

// sameState reports whether two records of one user differ in nothing that is
// announced.
func sameState(a, b snapshot) bool {
	return a.Username == b.Username && len(diff(a, b)) == 0
}

func identityEvent(name string, item identity) pendingEvent {
	return pendingEvent{Name: name, Data: map[string]any{
		"provider":    item.Provider,
		"connection":  item.Connection,
		"identity_id": item.ID,
	}}
}

// changedProfileFields lists the profile fields whose value differs. Values
// are never included.
func changedProfileFields(old, updated snapshot) []string {
	var changed []string
	for _, key := range profileKeys {
		if old.Profile[key] != updated.Profile[key] {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}
