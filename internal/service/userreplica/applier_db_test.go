// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres/sqlcgen"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

type recordingPublisher struct {
	subjects []string
	ids      []string
	fail     bool
}

func (p *recordingPublisher) PublishJetStream(_ context.Context, subject, msgID string, _ []byte) error {
	if p.fail {
		return errors.New("publish failed")
	}
	p.subjects = append(p.subjects, subject)
	p.ids = append(p.ids, msgID)
	return nil
}

// testDB connects to the database named by TEST_DATABASE_URL and resets the
// replica tables. It refuses a database whose name does not contain "test", so
// a URL exported for another purpose is never emptied.
func testDB(t *testing.T) (*Applier, DB) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("TEST_DATABASE_URL is not a valid database URL")
	}
	if !strings.Contains(config.Database, "test") {
		t.Fatalf("refusing to empty database %q: its name must contain \"test\"", config.Database)
	}
	if err := postgres.Migrate(dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.NewPool(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(context.Background(), "TRUNCATE user_replica, identity_event_outbox"); err != nil {
		t.Fatal(err)
	}
	return NewApplier(pool), pool
}

func upsert(t *testing.T, a *Applier, record string) {
	t.Helper()
	if err := a.Apply(context.Background(), Change{Kind: KindUpsert, Record: json.RawMessage(record)}); err != nil {
		t.Fatal(err)
	}
}

func outboxSubjects(t *testing.T, db DB) []string {
	t.Helper()
	rows, err := db.Query(context.Background(), "SELECT subject FROM identity_event_outbox ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestApplierLifecycle(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	rec := func(sub, user, updated, extra string) string {
		sep := ""
		if extra != "" {
			sep = ","
		}
		return `{"user_id":"` + sub + `","username":"` + user + `","email":"` + user + `@x.com","email_verified":true,"updated_at":"` + updated + `","identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"` + user + `"}` + sep + extra + `]}`
	}

	upsert(t, a, rec("auth0|1", "one", "2026-01-02T00:00:00Z", ""))
	first := len(outboxSubjects(t, db))
	if first == 0 {
		t.Fatal("a new base account should publish events")
	}

	upsert(t, a, rec("auth0|1", "one", "2026-01-02T00:00:00Z", ""))
	upsert(t, a, rec("auth0|1", "one", "2025-01-01T00:00:00Z", `{"connection":"github","provider":"github","user_id":7}`))
	if got := len(outboxSubjects(t, db)); got != first {
		t.Errorf("replayed and stale events changed the outbox: %d -> %d", first, got)
	}

	upsert(t, a, rec("auth0|1", "one", "2026-01-03T00:00:00Z", `{"connection":"github","provider":"github","user_id":7}`))
	if got := len(outboxSubjects(t, db)); got != first+1 {
		t.Errorf("a linked identity should add one event, got %d -> %d", first, got)
	}

	upsert(t, a, `{"user_id":"auth0|2","updated_at":"2026-01-01T00:00:00Z"}`)
	if got := len(outboxSubjects(t, db)); got != first+1 {
		t.Error("a base account without a username must publish nothing")
	}

	sub, ok, err := a.SubByUsername(ctx, "one")
	if err != nil || !ok || sub != "auth0|1" {
		t.Errorf("SubByUsername = %q %v %v", sub, ok, err)
	}

	upsert(t, a, rec("auth0|3", "three", "2026-01-01T00:00:00Z", ""))
	if err := a.MarkMerge(ctx, "auth0|3", "auth0|1"); err != nil {
		t.Fatal(err)
	}
	before := len(outboxSubjects(t, db))
	if err := a.Apply(ctx, Change{Kind: KindDelete, Record: json.RawMessage(`{"user_id":"auth0|3","deleted_at":"2026-02-01T00:00:00Z"}`)}); err != nil {
		t.Fatal(err)
	}
	subjects := outboxSubjects(t, db)
	if len(subjects) != before+1 || subjects[len(subjects)-1] != SubjectPrefix+eventUserMerged {
		t.Errorf("a merged account's deletion should publish user_merged, got %v", subjects)
	}

	upsert(t, a, rec("auth0|3", "three", "2026-03-01T00:00:00Z", ""))
	if got := len(outboxSubjects(t, db)); got != before+1 {
		t.Error("an event after deletion must be ignored")
	}
}

// account renders a base account whose database identity ID is not its username.
func account(sub, username string) string {
	return `{"user_id":"` + sub + `","username":"` + username + `","email":"` + username + `@x.com","email_verified":true,
		"updated_at":"2026-01-01T00:00:00Z",
		"identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"opaque-` + username + `"}]}`
}

func remove(t *testing.T, a *Applier, sub string) {
	t.Helper()
	record := json.RawMessage(`{"user_id":"` + sub + `","deleted_at":"2026-02-01T00:00:00Z"}`)
	if err := a.Apply(context.Background(), Change{Kind: KindDelete, Record: record}); err != nil {
		t.Fatalf("delete %s: %v", sub, err)
	}
}

func markMerge(t *testing.T, a *Applier, from, into string) {
	t.Helper()
	if err := a.MarkMerge(context.Background(), from, into); err != nil {
		t.Fatalf("mark %s into %s: %v", from, into, err)
	}
}

// lastEvent returns the subject and the envelope's user of the newest event.
func lastEvent(t *testing.T, db DB) (string, string) {
	t.Helper()
	var subject, sub string
	err := db.QueryRow(context.Background(),
		"SELECT subject, payload #>> '{user,sub}' FROM identity_event_outbox ORDER BY seq DESC LIMIT 1").Scan(&subject, &sub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(subject, SubjectPrefix), sub
}

// The whole stored payload is what consumers receive, so it must match the
// contract in docs/events/identity.md field by field.
func TestStoredEventPayload(t *testing.T) {
	a, db := testDB(t)
	wantLast := func(want string) {
		t.Helper()
		var payload []byte
		err := db.QueryRow(context.Background(), "SELECT payload FROM identity_event_outbox ORDER BY seq DESC LIMIT 1").Scan(&payload)
		if err != nil {
			t.Fatal(err)
		}
		var got, expected any
		if err := errors.Join(json.Unmarshal(payload, &got), json.Unmarshal([]byte(want), &expected)); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, expected) {
			t.Errorf("payload = %s\nwant %s", payload, want)
		}
	}

	upsert(t, a, account("auth0|a", "a"))
	upsert(t, a, account("auth0|b", "b"))
	wantLast(`{"occurred_at":"2026-01-01T00:00:00Z","user":{"sub":"auth0|b","username":"b"},
		"data":{"old_email":"","new_email":"b@x.com"}}`)

	markMerge(t, a, "auth0|a", "auth0|b")
	remove(t, a, "auth0|a")
	wantLast(`{"occurred_at":"2026-02-01T00:00:00Z","user":{"sub":"auth0|b","username":"b"},
		"data":{"merged_user":{"sub":"auth0|a","username":"a"}}}`)
}

func TestSubByUsernameIgnoresIdentityID(t *testing.T) {
	a, _ := testDB(t)
	upsert(t, a, account("auth0|opaque123", "jdoe"))
	upsert(t, a, `{"user_id":"github|9","username":"social","updated_at":"2026-01-01T00:00:00Z",
		"identities":[{"connection":"github","provider":"github","user_id":9}]}`)

	sub, ok, err := a.SubByUsername(context.Background(), "jdoe")
	if err != nil || !ok || sub != "auth0|opaque123" {
		t.Errorf("SubByUsername = %q %v %v", sub, ok, err)
	}
	if sub, ok, err := a.SubByUsername(context.Background(), "social"); err != nil || ok {
		t.Errorf("a social account matched: %q %v", sub, err)
	}
}

// The username of a merged-away account resolves to the live account it ended
// up in, and never to a deleted one.
func TestSubByUsernameFollowsMerges(t *testing.T) {
	const from, into, final = "auth0|a", "auth0|b", "auth0|c"
	tests := []struct {
		name  string
		setup func(t *testing.T, a *Applier)
		want  string
	}{
		{"merged account", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, from)
		}, into},
		{"survivor merged away later", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, from)
			markMerge(t, a, into, final)
			remove(t, a, into)
		}, final},
		{"survivor deleted later", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, from)
			remove(t, a, into)
		}, ""},
		{"username taken by a new account", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, from)
			upsert(t, a, account("auth0|new", "a"))
		}, "auth0|new"},
		{"username merged away twice", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, from)
			upsert(t, a, account("auth0|new", "a"))
			markMerge(t, a, "auth0|new", final)
			later := json.RawMessage(`{"user_id":"auth0|new","deleted_at":"2026-03-01T00:00:00Z"}`)
			if err := a.Apply(context.Background(), Change{Kind: KindDelete, Record: later}); err != nil {
				t.Fatal(err)
			}
		}, final},
		{"plain deletion", func(t *testing.T, a *Applier) {
			remove(t, a, from)
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, _ := testDB(t)
			for sub, username := range map[string]string{from: "a", into: "b", final: "c"} {
				upsert(t, a, account(sub, username))
			}
			tt.setup(t, a)

			sub, found, err := a.SubByUsername(context.Background(), "a")
			if err != nil || sub != tt.want || found != (tt.want != "") {
				t.Errorf("SubByUsername = %q %v %v, want %q", sub, found, err, tt.want)
			}
		})
	}
}

func TestMergeSurvivor(t *testing.T) {
	const from, into, final = "auth0|a", "auth0|b", "auth0|c"
	tests := []struct {
		name  string
		setup func(t *testing.T, a *Applier)
		event string
		user  string
	}{
		{"live survivor", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
		}, eventUserMerged, into},
		{"survivor deleted first", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			remove(t, a, into)
		}, eventUserDeleted, from},
		{"survivor merged away first", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			markMerge(t, a, into, final)
			remove(t, a, into)
		}, eventUserMerged, final},
		{"survivor marked but not deleted yet", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			markMerge(t, a, into, final)
		}, eventUserMerged, into},
		{"end of the chain deleted", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			markMerge(t, a, into, final)
			remove(t, a, into)
			remove(t, a, final)
		}, eventUserDeleted, from},
		{"accounts merged into each other", func(t *testing.T, a *Applier) {
			markMerge(t, a, from, into)
			markMerge(t, a, into, from)
			remove(t, a, into)
		}, eventUserDeleted, from},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, db := testDB(t)
			for sub, username := range map[string]string{from: "a", into: "b", final: "c"} {
				upsert(t, a, account(sub, username))
			}
			tt.setup(t, a)
			remove(t, a, from)

			if event, user := lastEvent(t, db); event != tt.event || user != tt.user {
				t.Errorf("got %s for %s, want %s for %s", event, user, tt.event, tt.user)
			}
			row, err := sqlcgen.New(db).GetUser(context.Background(), from)
			if err != nil || !row.DeletedAt.Valid || row.UserData != nil {
				t.Errorf("the merged account is still live: %+v %v", row, err)
			}
			if merged := tt.event == eventUserMerged; row.MergedIntoSub.Valid != merged || (merged && row.MergedIntoSub.String != tt.user) {
				t.Errorf("merged_into_sub = %+v", row.MergedIntoSub)
			}
		})
	}
}

// A user can be deleted before the backfill has stored them.
func TestDeleteBeforeBackfill(t *testing.T) {
	a, db := testDB(t)
	remove(t, a, "auth0|unnamed")
	if got := outboxSubjects(t, db); len(got) != 0 {
		t.Errorf("a deletion that names no LFID published %v", got)
	}

	deletion := Change{Kind: KindDelete, Record: json.RawMessage(account("auth0|early", "early"))}
	for range 2 {
		if err := a.Apply(context.Background(), deletion); err != nil {
			t.Fatal(err)
		}
	}
	if got := outboxSubjects(t, db); len(got) != 1 {
		t.Errorf("a replayed deletion must publish once, got %v", got)
	}
	if event, user := lastEvent(t, db); event != eventUserDeleted || user != "auth0|early" {
		t.Errorf("got %s for %s", event, user)
	}

	upsert(t, a, account("auth0|early", "early"))
	if got := outboxSubjects(t, db); len(got) != 1 {
		t.Errorf("a late backfill of a deleted user published %v", got)
	}
}

// A deletion needs only the user's ID, so nothing else in its record may keep
// the user's data in the replica.
func TestDeleteWithUnusableFields(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	upsert(t, a, account("auth0|odd", "odd"))

	record := `{"user_id":"auth0|odd","username":"odd","email":["odd@x.com"],"email_verified":"maybe","identities":"none","user_metadata":7}`
	if err := a.Apply(ctx, Change{Kind: KindDelete, Record: json.RawMessage(record)}); err != nil {
		t.Fatal(err)
	}

	row, err := sqlcgen.New(db).GetUser(ctx, "auth0|odd")
	if err != nil {
		t.Fatal(err)
	}
	if !row.DeletedAt.Valid || row.UserData != nil {
		t.Errorf("deleted_at set = %v, user data = %s; want a tombstone without data", row.DeletedAt.Valid, row.UserData)
	}
	if event, user := lastEvent(t, db); event != eventUserDeleted || user != "auth0|odd" {
		t.Errorf("got %s for %s", event, user)
	}
}

// Postgres refuses a NUL in jsonb, so a user with one must be stored without it,
// and the same record again must not count as a change.
func TestRecordWithNULIsStored(t *testing.T) {
	a, db := testDB(t)
	record := `{"user_id":"auth0|nul","username":"nul","updated_at":"2026-01-01T00:00:00Z",` +
		`"identities":[{"connection":"Username-Password-Authentication","user_id":"nul"}],` +
		`"user_metadata":{"bio":"a\u0000b"}}`
	upsert(t, a, record)

	row, err := sqlcgen.New(db).GetUser(context.Background(), "auth0|nul")
	if err != nil {
		t.Fatal(err)
	}
	if bio := mustSnapshot(t, string(row.UserData)).Profile["bio"]; bio != `"ab"` {
		t.Errorf("stored bio = %s", bio)
	}

	before := len(outboxSubjects(t, db))
	upsert(t, a, record)
	if after := len(outboxSubjects(t, db)); before == 0 || after != before {
		t.Errorf("outbox events: %d, then %d after the same record", before, after)
	}
}

// A verified flag reported as a string must count the same in the published
// events and in the database's verified-email lookup.
func TestStringFlagReachesEmailLookup(t *testing.T) {
	a, db := testDB(t)
	upsert(t, a, `{"user_id":"auth0|flag","username":"flag","email":"Flag@x.com","email_verified":"true",
		"updated_at":"2026-01-01T00:00:00Z","identities":[
		{"connection":"email","provider":"email","user_id":"e1","profileData":{"email":"alt@x.com","email_verified":"true"}},
		{"connection":"corp-saml","provider":"samlp","user_id":"s1","profileData":{"email":["c@x.com"],"email_verified":"yes"}}]}`)

	want := []string{
		SubjectPrefix + eventIdentityLinked,
		SubjectPrefix + eventEmailAdded,
		SubjectPrefix + eventEmailAdded,
		SubjectPrefix + eventPrimaryEmailChanged,
	}
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	var emails []string
	if err := db.QueryRow(context.Background(),
		"SELECT user_replica_verified_emails(user_data) FROM user_replica WHERE sub = 'auth0|flag'").Scan(&emails); err != nil {
		t.Fatal(err)
	}
	slices.Sort(emails)
	if !slices.Equal(emails, []string{"alt@x.com", "flag@x.com"}) {
		t.Errorf("verified emails in the database = %v", emails)
	}
}

// Nothing is published for an account stored without a username, so the event
// that supplies one announces everything already stored.
func TestUsernameAddedLater(t *testing.T) {
	a, db := testDB(t)
	record := func(username string) string {
		return `{"user_id":"auth0|late",` + username + `"email":"late@x.com","email_verified":true,
			"updated_at":"2026-01-01T00:00:00Z",
			"identities":[{"connection":"github","provider":"github","user_id":7}]}`
	}
	upsert(t, a, record(""))
	if got := outboxSubjects(t, db); len(got) != 0 {
		t.Fatalf("an account without a username published %v", got)
	}

	want := []string{
		SubjectPrefix + eventIdentityLinked,
		SubjectPrefix + eventEmailAdded,
		SubjectPrefix + eventPrimaryEmailChanged,
	}
	for range 2 {
		upsert(t, a, record(`"username":"late",`))
		if got := outboxSubjects(t, db); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// A stream record that omits a field the stored user has is rejected without a
// trace, and the user's full record then applies the real change.
func TestPartialRecord(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	record := func(updated, extra string) json.RawMessage {
		return json.RawMessage(`{"user_id":"auth0|p","username":"p","email":"p@x.com","email_verified":true,
			"updated_at":"` + updated + `","identities":[{"connection":"github","provider":"github","user_id":7}]` + extra + `}`)
	}
	const metadata = `,"user_metadata":{"job_title":"a","meeting_email":"p@x.com"}`
	upsert(t, a, string(record("2026-01-01T00:00:00Z", metadata)))
	before := outboxSubjects(t, db)

	partial := Change{Kind: KindUpsert, Record: record("2026-01-02T00:00:00Z", ""), MayOmitFields: true}
	if err := a.Apply(ctx, partial); !errors.Is(err, ErrPartialRecord) {
		t.Fatalf("partial record: got %v, want ErrPartialRecord", err)
	}
	if got := outboxSubjects(t, db); !slices.Equal(got, before) {
		t.Fatalf("a rejected record published %v", got[len(before):])
	}

	// An event older than the stored user is ignored, partial or not.
	stale := Change{Kind: KindUpsert, Record: record("2025-01-01T00:00:00Z", ""), MayOmitFields: true}
	if err := a.Apply(ctx, stale); err != nil {
		t.Fatalf("stale partial record: %v", err)
	}

	// The same record read from Auth0 is complete, so the field was cleared.
	upsert(t, a, string(partial.Record))
	want := append(slices.Clone(before), SubjectPrefix+eventMeetingEmailChanged, SubjectPrefix+eventProfileUpdated)
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A stream record that lacks a field is not stored as a user's baseline, and the
// same record read from Auth0 is.
func TestPartialFirstSeenRecord(t *testing.T) {
	a, db := testDB(t)
	record := json.RawMessage(`{"user_id":"auth0|f","username":"f","email":"f@x.com","email_verified":true,
		"updated_at":"2026-01-01T00:00:00Z","identities":[]}`)

	err := a.Apply(context.Background(), Change{Kind: KindUpsert, Record: record, MayOmitFields: true})
	if !errors.Is(err, ErrPartialRecord) {
		t.Fatalf("got %v, want ErrPartialRecord", err)
	}
	if _, err := sqlcgen.New(db).GetUser(context.Background(), "auth0|f"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("a partial record was stored: %v", err)
	}

	upsert(t, a, string(record))
	want := []string{SubjectPrefix + eventEmailAdded, SubjectPrefix + eventPrimaryEmailChanged}
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A stream record that has the stored user's updated_at but another state is not
// applied, because it can be the older of the two. The full record settles it.
func TestSameTimeRecords(t *testing.T) {
	a, db := testDB(t)
	record := func(identities string) json.RawMessage {
		return json.RawMessage(`{"user_id":"auth0|t","username":"t","email":"t@x.com","email_verified":true,
			"updated_at":"2026-01-01T00:00:00.123Z","user_metadata":{},"identities":[` + identities + `]}`)
	}
	apply := func(record json.RawMessage) error {
		return a.Apply(context.Background(), Change{Kind: KindUpsert, Record: record, MayOmitFields: true})
	}
	first, second := record(""), record(`{"connection":"github","provider":"github","user_id":7}`)

	if err := apply(first); err != nil {
		t.Fatal(err)
	}
	if err := apply(second); !errors.Is(err, ErrAmbiguousOrder) {
		t.Fatalf("second record: got %v, want ErrAmbiguousOrder", err)
	}
	upsert(t, a, string(second))
	want := []string{
		SubjectPrefix + eventEmailAdded,
		SubjectPrefix + eventPrimaryEmailChanged,
		SubjectPrefix + eventIdentityLinked,
	}

	if err := apply(first); !errors.Is(err, ErrAmbiguousOrder) {
		t.Fatalf("replayed first record: got %v, want ErrAmbiguousOrder", err)
	}
	upsert(t, a, string(second))
	if err := apply(second); err != nil {
		t.Fatalf("replayed second record: %v", err)
	}
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A stream record without a readable updated_at is not ordered by the time of its
// event, which can be later than the stored user's. A deleted user stays deleted
// without a read.
func TestRecordWithoutUpdatedAt(t *testing.T) {
	a, db := testDB(t)
	record := func(updated, identities string) json.RawMessage {
		return json.RawMessage(`{"user_id":"auth0|n","username":"n","email":"n@x.com","email_verified":true,` + updated +
			`"user_metadata":{},"identities":[` + identities + `]}`)
	}
	apply := func(record json.RawMessage) error {
		return a.Apply(context.Background(), Change{
			Kind: KindUpsert, Record: record, MayOmitFields: true,
			EventTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		})
	}

	if err := apply(record("", "")); !errors.Is(err, ErrPartialRecord) {
		t.Fatalf("first seen: got %v, want ErrPartialRecord", err)
	}
	upsert(t, a, string(record(`"updated_at":"2026-01-01T00:00:00Z",`, `{"connection":"github","provider":"github","user_id":7}`)))
	want := outboxSubjects(t, db)
	for _, updated := range []string{"", `"updated_at":null,`, `"updated_at":"yesterday",`} {
		if err := apply(record(updated, "")); !errors.Is(err, ErrPartialRecord) {
			t.Errorf("%q: got %v, want ErrPartialRecord", updated, err)
		}
	}
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("a record without a time published %v", got[len(want):])
	}

	remove(t, a, "auth0|n")
	if err := apply(record("", "")); err != nil {
		t.Errorf("deleted user: %v", err)
	}
}

// The backfill's first insert of a user is not a change, so it stores the user
// and publishes nothing. The user's later deletion is published.
func TestSilentFirstInsert(t *testing.T) {
	a, db := testDB(t)
	change := Change{Kind: KindUpsert, Record: json.RawMessage(account("auth0|s", "s")), Silent: true, KeepSameTime: true}
	if err := a.Apply(context.Background(), change); err != nil {
		t.Fatal(err)
	}
	if sub, ok, err := a.SubByUsername(context.Background(), "s"); err != nil || !ok || sub != "auth0|s" {
		t.Errorf("the user was not stored: %q %v %v", sub, ok, err)
	}
	if got := outboxSubjects(t, db); len(got) != 0 {
		t.Errorf("a silent first insert published %v", got)
	}

	remove(t, a, "auth0|s")
	if got := outboxSubjects(t, db); !slices.Equal(got, []string{SubjectPrefix + eventUserDeleted}) {
		t.Errorf("the deletion of a backfilled user published %v", got)
	}
}

// A backfilled user does not replace a different stored user with the same
// updated_at, and does replace an older one.
func TestBackfillKeepsSameTimeUser(t *testing.T) {
	a, db := testDB(t)
	record := func(updated, identities string) string {
		return `{"user_id":"auth0|b","username":"b","email":"b@x.com","email_verified":true,
			"updated_at":"` + updated + `","identities":[` + identities + `]}`
	}
	backfill := func(record string) {
		t.Helper()
		change := Change{Kind: KindUpsert, Record: json.RawMessage(record), Silent: true, KeepSameTime: true}
		if err := a.Apply(context.Background(), change); err != nil {
			t.Fatal(err)
		}
	}
	const linked = `{"connection":"github","provider":"github","user_id":7}`
	upsert(t, a, record("2026-01-01T00:00:00Z", linked))
	want := outboxSubjects(t, db)

	backfill(record("2026-01-01T00:00:00Z", ""))
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("a same-time backfill published %v", got[len(want):])
	}
	// The link is still stored, so the same event again changes nothing.
	upsert(t, a, record("2026-01-01T00:00:00Z", linked))
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("a same-time backfill replaced the stored user: %v", got[len(want):])
	}

	backfill(record("2026-01-02T00:00:00Z", ""))
	want = append(want, SubjectPrefix+eventIdentityUnlinked)
	if got := outboxSubjects(t, db); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// An account whose subject has no auth0| prefix publishes its deletion and its
// merge when the applier accepts any base account.
func TestDeleteAnyBaseAccount(t *testing.T) {
	_, db := testDB(t)
	a := NewApplier(db, WithAnyBaseAccount())
	upsert(t, a, account("uuid-a", "a"))
	upsert(t, a, account("uuid-b", "b"))

	markMerge(t, a, "uuid-a", "uuid-b")
	remove(t, a, "uuid-a")
	if event, user := lastEvent(t, db); event != eventUserMerged || user != "uuid-b" {
		t.Errorf("merge: got %s for %s", event, user)
	}
	remove(t, a, "uuid-b")
	if event, user := lastEvent(t, db); event != eventUserDeleted || user != "uuid-b" {
		t.Errorf("deletion: got %s for %s", event, user)
	}
}

func TestMarkMergeRejectsDeletedSurvivor(t *testing.T) {
	a, _ := testDB(t)
	upsert(t, a, account("auth0|a", "a"))
	upsert(t, a, account("auth0|b", "b"))
	remove(t, a, "auth0|b")

	var notFound errs.NotFound
	if err := a.MarkMerge(context.Background(), "auth0|a", "auth0|b"); !errors.As(err, &notFound) {
		t.Errorf("got %v, want not found", err)
	}
}

// A merge waits for a deletion of its survivor that is still committing, so it
// cannot mark an account that is gone by the time the mark is stored.
func TestMarkMergeWaitsForSurvivorDeletion(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	upsert(t, a, account("auth0|a", "a"))
	upsert(t, a, account("auth0|b", "b"))

	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := sqlcgen.New(tx)
	if err := queries.LockUser(ctx, "auth0|b"); err != nil {
		t.Fatal(err)
	}
	if err := queries.TombstoneUser(ctx, sqlcgen.TombstoneUserParams{Sub: "auth0|b", DeletedAt: timestamp(time.Now())}); err != nil {
		t.Fatal(err)
	}

	marked := make(chan error, 1)
	go func() { marked <- a.MarkMerge(ctx, "auth0|a", "auth0|b") }()
	select {
	case err := <-marked:
		t.Fatalf("the merge did not wait for the deletion: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var notFound errs.NotFound
	if err := <-marked; !errors.As(err, &notFound) {
		t.Errorf("got %v, want not found", err)
	}
}

func TestPurgeTombstones(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	for sub, username := range map[string]string{"auth0|gone": "gone", "auth0|merged": "merged", "auth0|kept": "kept"} {
		upsert(t, a, account(sub, username))
	}
	markMerge(t, a, "auth0|merged", "auth0|kept")
	remove(t, a, "auth0|gone")
	remove(t, a, "auth0|merged")

	queries := sqlcgen.New(db)
	purge := func(cutoff string) int64 {
		at, err := time.Parse(time.DateOnly, cutoff)
		if err != nil {
			t.Fatal(err)
		}
		purged, err := queries.PurgeTombstones(ctx, timestamp(at))
		if err != nil {
			t.Fatal(err)
		}
		return purged
	}
	if got := purge("2026-01-15"); got != 0 {
		t.Errorf("purged %d tombstones newer than the cutoff", got)
	}
	if got := purge("2026-03-01"); got != 1 {
		t.Errorf("purged %d, want only the plain deletion while the survivor is live", got)
	}
	remove(t, a, "auth0|kept")
	if got := purge("2026-03-01"); got != 2 {
		t.Errorf("purged %d, want the survivor and the account merged into it", got)
	}
}

func TestRelayPublishesInOrderAndRetries(t *testing.T) {
	a, db := testDB(t)
	upsert(t, a, `{"user_id":"auth0|1","username":"one","email":"o@x.com","email_verified":true,"updated_at":"2026-01-01T00:00:00Z",
		"identities":[{"connection":"github","provider":"github","user_id":7}]}`)
	want := outboxSubjects(t, db)

	failing := &recordingPublisher{fail: true}
	relay := NewRelay(db, failing)
	if _, err := relay.drain(context.Background()); err == nil {
		t.Fatal("a failed publish should be reported")
	}

	pub := &recordingPublisher{}
	relay = NewRelay(db, pub)
	if _, err := relay.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !equalStrings(pub.subjects, want) {
		t.Errorf("published %v, want %v", pub.subjects, want)
	}
	if _, err := relay.drain(context.Background()); err != nil || len(pub.subjects) != len(want) {
		t.Error("sent rows must not be published again")
	}
}

// stallingPublisher acknowledges a number of events, then answers no more
// before the context ends.
type stallingPublisher struct {
	recordingPublisher
	acknowledge int
}

func (p *stallingPublisher) PublishJetStream(ctx context.Context, subject, msgID string, data []byte) error {
	if len(p.ids) == p.acknowledge {
		<-ctx.Done()
		return ctx.Err()
	}
	return p.recordingPublisher.PublishJetStream(ctx, subject, msgID, data)
}

// Events acknowledged before the stream stalls are marked sent, and the next
// pass publishes the rest.
func TestRelayCommitsBeforeAStalledPublish(t *testing.T) {
	a, db := testDB(t)
	upsert(t, a, account("auth0|1", "one"))
	want := outboxSubjects(t, db)

	stalled := &stallingPublisher{acknowledge: 1}
	relay := NewRelay(db, stalled)
	relay.publishTimeout = 100 * time.Millisecond
	if sent, err := relay.drain(context.Background()); sent != 1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %d sent and %v, want 1 and a timeout", sent, err)
	}

	pub := &recordingPublisher{}
	if _, err := NewRelay(db, pub).drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pub.subjects, want[1:]) {
		t.Errorf("published %v, want %v", pub.subjects, want[1:])
	}
}

// A pass that stalls on the database ends at its timeout and gives up the relay
// lock, so another relay can publish.
func TestRelayPassTimesOut(t *testing.T) {
	a, db := testDB(t)
	ctx := context.Background()
	upsert(t, a, account("auth0|1", "one"))
	want := outboxSubjects(t, db)

	blocker, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, "LOCK TABLE identity_event_outbox IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}

	relay := NewRelay(db, &recordingPublisher{})
	relay.passTimeout = 200 * time.Millisecond
	if _, err := relay.drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("drain: got %v, want a timeout", err)
	}
	if err := relay.maintain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("maintain: got %v, want a timeout", err)
	}

	// The table is still locked, so only the relay lock is checked here. The
	// server drops it when it notices the closed connection.
	deadline := time.Now().Add(5 * time.Second)
	for {
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		locked, err := sqlcgen.New(tx).TryLockOutboxRelay(ctx)
		_ = tx.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if locked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a pass that timed out kept the relay lock")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pub := &recordingPublisher{}
	if _, err := NewRelay(db, pub).drain(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pub.subjects, want) {
		t.Errorf("published %v, want %v", pub.subjects, want)
	}
}
