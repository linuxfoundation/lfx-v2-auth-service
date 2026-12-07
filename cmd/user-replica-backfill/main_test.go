// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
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
		if !change.Silent || change.Kind != userreplica.KindUpsert {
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

func TestBackfillLimitAndFailures(t *testing.T) {
	a := &fakeApplier{failOn: `{"bad":true}`}
	got, err := backfill(context.Background(), walkOf(`{"bad":true}`, `{"ok":1}`, `{"ok":2}`), a, true, false, 2)
	if err != nil || got != (tally{Seen: 2, Applied: 1, Failed: 1}) {
		t.Fatalf("got %+v %v", got, err)
	}
}
