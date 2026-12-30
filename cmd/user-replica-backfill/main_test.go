// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

type fakeApplier struct {
	changes []userreplica.Change
	failOn  string
}

func (f *fakeApplier) Apply(_ context.Context, change userreplica.Change) error {
	if string(change.Record) == f.failOn {
		return errors.New("apply failed")
	}
	f.changes = append(f.changes, change)
	return nil
}

func walkOf(records ...string) func(context.Context, func(json.RawMessage) error) error {
	return func(_ context.Context, visit func(json.RawMessage) error) error {
		for _, record := range records {
			if err := visit(json.RawMessage(record)); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestBackfillAppliesSilently(t *testing.T) {
	a := &fakeApplier{}
	got, err := backfill(context.Background(), walkOf(`{"a":1}`, `{"b":2}`), a, true, false, 0)
	if err != nil || got != (tally{Seen: 2, Applied: 2}) {
		t.Fatalf("got %+v %v", got, err)
	}
	for _, change := range a.changes {
		if !change.Silent || !change.KeepSameTime || change.Kind != userreplica.KindUpsert {
			t.Errorf("unexpected change %+v", change)
		}
	}
}

func TestBackfillDryRunWritesNothing(t *testing.T) {
	a := &fakeApplier{}
	got, err := backfill(context.Background(), walkOf(`{"a":1}`), a, true, true, 0)
	if err != nil || got.Seen != 1 || got.Applied != 0 || len(a.changes) != 0 {
		t.Fatalf("got %+v %v", got, err)
	}
}

// The walk must stop on the last wanted user: going on to the next one can read
// further pages, and fail on them, after the requested work is done.
func TestBackfillStopsOnTheLimit(t *testing.T) {
	for _, tt := range []struct {
		name   string
		dryRun bool
		failOn string
		want   tally
	}{
		{"applied", false, "", tally{Seen: 2, Applied: 2}},
		{"last one failed", false, `{"b":2}`, tally{Seen: 2, Applied: 1, Failed: 1}},
		{"dry run", true, "", tally{Seen: 2}},
	} {
		walk := func(ctx context.Context, visit func(json.RawMessage) error) error {
			if err := walkOf(`{"a":1}`, `{"b":2}`)(ctx, visit); err != nil {
				return err
			}
			return errors.New("the walk went on past the limit")
		}
		got, err := backfill(context.Background(), walk, &fakeApplier{failOn: tt.failOn}, true, tt.dryRun, 2)
		if err != nil || got != tt.want {
			t.Errorf("%s: got %+v %v", tt.name, got, err)
		}
	}
}

// The operator needs to know which user failed, without the full ID in the log.
func TestBackfillLogsTheFailedUser(t *testing.T) {
	const id = "auth0|0123456789abcdef"
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	record := `{"user_id":"` + id + `"}`
	if _, err := backfill(context.Background(), walkOf(record), &fakeApplier{failOn: record}, true, false, 0); err != nil {
		t.Fatal(err)
	}

	var entry struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal(logs.Bytes(), &entry); err != nil {
		t.Fatalf("log %q: %v", logs.String(), err)
	}
	if entry.UserID != redaction.Redact(id) || strings.Contains(logs.String(), id) {
		t.Errorf("logged %s", logs.String())
	}
}

func TestBackfillLimitAndFailures(t *testing.T) {
	a := &fakeApplier{failOn: `{"bad":true}`}
	got, err := backfill(context.Background(), walkOf(`{"bad":true}`, `{"ok":1}`, `{"ok":2}`), a, true, false, 2)
	if err != nil || got != (tally{Seen: 2, Applied: 1, Failed: 1}) {
		t.Fatalf("got %+v %v", got, err)
	}
}
