// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"encoding/json"
	"testing"
)

func mustSnapshot(t *testing.T, record string) snapshot {
	t.Helper()
	snap, err := parseSnapshot(json.RawMessage(record))
	if err != nil {
		t.Fatalf("parseSnapshot: %v", err)
	}
	return snap
}

func eventNames(events []pendingEvent) []string {
	names := make([]string, 0, len(events))
	for _, event := range events {
		names = append(names, event.Name)
	}
	return names
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSanitize(t *testing.T) {
	out, err := sanitize(json.RawMessage(`{"user_id":"auth0|1","identities":[
		{"connection":"github","user_id":12345678901234567,"access_token":"s","refresh_token":"r"},
		{"connection":"google-oauth2","user_id":"abc"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Identities []map[string]any `json:"identities"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Identities[0]["user_id"] != "12345678901234567" {
		t.Errorf("numeric user_id = %v, want exact string", got.Identities[0]["user_id"])
	}
	if got.Identities[1]["user_id"] != "abc" {
		t.Errorf("string user_id = %v", got.Identities[1]["user_id"])
	}
	for _, key := range credentialKeys {
		if _, ok := got.Identities[0][key]; ok {
			t.Errorf("%s was not removed", key)
		}
	}
}

func TestLFIDGate(t *testing.T) {
	tests := []struct {
		name    string
		record  string
		hasLFID bool
		missing bool
	}{
		{"base with username", `{"user_id":"auth0|1","username":"jdoe"}`, true, false},
		{"base without username", `{"user_id":"auth0|1"}`, false, true},
		{"social with username", `{"user_id":"github|1","username":"x"}`, false, false},
	}
	for _, tt := range tests {
		snap := mustSnapshot(t, tt.record)
		if snap.hasLFID() != tt.hasLFID || snap.missingLFID() != tt.missing {
			t.Errorf("%s: hasLFID=%v missingLFID=%v", tt.name, snap.hasLFID(), snap.missingLFID())
		}
	}
	local := mustSnapshot(t, `{"user_id":"3f2a","username":"x"}`)
	local.anyBase = true
	if !local.hasLFID() {
		t.Error("any-base mode should accept a UUID subject with a username")
	}
}

func TestDiff(t *testing.T) {
	base := `"user_id":"auth0|1","username":"jdoe","email":"a@x.com","email_verified":true`
	alt := `{"connection":"email","provider":"email","user_id":"e1","profileData":{"email":"b@x.com","email_verified":true}}`
	gh := `{"connection":"github","provider":"github","user_id":1}`

	tests := []struct {
		name     string
		old, new string
		want     []string
	}{
		{"new user", `{}`, `{` + base + `,"identities":[` + gh + `]}`,
			[]string{"identity_linked", "email_added", "primary_email_changed"}},
		{"no change", `{` + base + `}`, `{` + base + `}`, []string{}},
		{"alternate added", `{` + base + `}`, `{` + base + `,"identities":[` + alt + `]}`,
			[]string{"email_added"}},
		{"unverified alternate", `{` + base + `}`,
			`{` + base + `,"identities":[{"connection":"email","user_id":"e","profileData":{"email":"c@x.com","email_verified":false}}]}`,
			[]string{}},
		{"unlinked and removed", `{` + base + `,"identities":[` + gh + `,` + alt + `]}`, `{` + base + `}`,
			[]string{"identity_unlinked", "email_removed"}},
		{"profile", `{` + base + `,"user_metadata":{"job_title":"a"}}`, `{` + base + `,"user_metadata":{"job_title":"b"}}`,
			[]string{"profile_updated"}},
		{"unmodeled metadata ignored", `{` + base + `}`, `{` + base + `,"user_metadata":{"other":"b"}}`, []string{}},
		{"database identity not announced", `{` + base + `}`,
			`{` + base + `,"identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"h"}]}`,
			[]string{}},
		{"meeting email verified", `{` + base + `}`, `{` + base + `,"user_metadata":{"meeting_email":"A@x.com"}}`,
			[]string{"meeting_email_changed"}},
		{"meeting email unverified", `{` + base + `}`, `{` + base + `,"user_metadata":{"meeting_email":"z@x.com"}}`,
			[]string{}},
		{"meeting email before removal", `{` + base + `,"user_metadata":{"meeting_email":"b@x.com"},"identities":[` + alt + `]}`, `{` + base + `}`,
			[]string{"meeting_email_changed", "email_removed"}},
	}
	for _, tt := range tests {
		got := eventNames(diff(mustSnapshot(t, tt.old), mustSnapshot(t, tt.new)))
		if !equalStrings(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestPrimaryEmailVerifiedByIdentity(t *testing.T) {
	snap := mustSnapshot(t, `{"user_id":"auth0|1","email":"a@x.com","email_verified":false,
		"identities":[{"connection":"email","user_id":"e","profileData":{"email":"A@x.com","email_verified":true}}]}`)
	if snap.primaryEmail() != "a@x.com" {
		t.Errorf("primary = %q", snap.primaryEmail())
	}
}

func TestOmitsFields(t *testing.T) {
	alt := func(profile string) string {
		return `"identities":[{"connection":"email","provider":"email","user_id":"e1"` + profile + `}]`
	}
	verified := `,"profileData":{"email":"b@x.com","email_verified":true}`
	stored := `{"user_id":"auth0|1","username":"jdoe","email":"a@x.com","email_verified":true,
		"user_metadata":{"job_title":"a"},"logins_count":4,` + alt(verified) + `}`
	const root = `"user_id":"auth0|1","username":"jdoe","email":"a@x.com","email_verified":true`
	const metadata = `,"user_metadata":{"job_title":"a"},`

	tests := []struct {
		name             string
		stored, incoming string
		want             bool
	}{
		{"complete", stored, `{` + root + metadata + alt(verified) + `}`, false},
		{"no username", stored, `{"user_id":"auth0|1","email":"a@x.com","email_verified":true` + metadata + alt(verified) + `}`, true},
		{"no email", stored, `{"user_id":"auth0|1","username":"jdoe","email_verified":true` + metadata + alt(verified) + `}`, true},
		{"no email_verified", stored, `{"user_id":"auth0|1","username":"jdoe","email":"a@x.com"` + metadata + alt(verified) + `}`, true},
		{"no user_metadata", stored, `{` + root + `,` + alt(verified) + `}`, true},
		{"no identities", stored, `{` + root + `,"user_metadata":{"job_title":"a"}}`, true},
		{"no profileData", stored, `{` + root + metadata + alt("") + `}`, true},
		{"profileData without email_verified", stored, `{` + root + metadata + alt(`,"profileData":{"email":"b@x.com"}`) + `}`, true},
		{"cleared fields", stored, `{"user_id":"auth0|1","username":"","email":null,"email_verified":false,"user_metadata":{},"identities":[]}`, false},
		{"metadata key removed", stored, `{` + root + `,"user_metadata":{},` + alt(verified) + `}`, false},
		{"unlinked email identity", stored, `{` + root + `,"user_metadata":{"job_title":"a"},"identities":[]}`, false},
		{"new email identity", `{` + root + `}`, `{` + root + `,` + alt(verified) + `}`, false},
		{"new email identity without profileData", `{` + root + `}`, `{` + root + `,` + alt("") + `}`, true},
		{"new email identity without email_verified", `{` + root + `}`, `{` + root + `,` + alt(`,"profileData":{"email":"b@x.com"}`) + `}`, true},
		{"email identity stored without profileData", `{` + root + `,` + alt("") + `}`, `{` + root + `,` + alt("") + `}`, false},
		{"first seen, complete", "", `{` + root + metadata + alt(verified) + `}`, false},
		{"first seen, empty fields", "", `{"user_id":"auth0|1","username":"","email":"","email_verified":false,"user_metadata":{},"identities":[]}`, false},
		{"first seen without username", "", `{"user_id":"auth0|1","email":"a@x.com","email_verified":true` + metadata + alt(verified) + `}`, true},
		{"first seen without user_metadata", "", `{` + root + `,` + alt(verified) + `}`, true},
		{"first seen without profileData", "", `{` + root + metadata + alt("") + `}`, true},
		{"nothing stored to omit", `{"user_id":"auth0|1","user_metadata":{},"email_verified":false}`, `{"user_id":"auth0|1"}`, false},
	}
	for _, tt := range tests {
		got, err := omitsFields(json.RawMessage(tt.stored), json.RawMessage(tt.incoming))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

// A null identity ID is stored as an empty string, so the stored record and a
// replay of the incoming one must name the same identity.
func TestNullIdentityIDIsStable(t *testing.T) {
	const record = `{"user_id":"auth0|1","username":"jdoe","identities":[{"connection":"github","provider":"github","user_id":null}]}`
	stored, err := sanitize(json.RawMessage(record))
	if err != nil {
		t.Fatal(err)
	}
	if got := eventNames(diff(mustSnapshot(t, string(stored)), mustSnapshot(t, record))); len(got) != 0 {
		t.Errorf("a replayed record published %v", got)
	}
}
