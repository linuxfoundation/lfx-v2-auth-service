// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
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

// testDB connects to the database named by TEST_DATABASE_URL, which must be
// disposable, and resets the replica tables.
func testDB(t *testing.T) (*Applier, DB) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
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
