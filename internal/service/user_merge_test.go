// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/api"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

type fakeReplica struct {
	markErr error
	marked  [2]string
	subs    map[string]string
	subErr  error
}

func (f *fakeReplica) MarkMerge(_ context.Context, from, into string) error {
	f.marked = [2]string{from, into}
	return f.markErr
}

func (f *fakeReplica) SubByUsername(_ context.Context, username string) (string, bool, error) {
	sub, ok := f.subs[username]
	return sub, ok, f.subErr
}

func TestNotifyUserMerge(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		replica *fakeReplica
		success bool
		wantErr string
	}{
		{"recorded", `{"op":"fyi","from_user_id":"a","to_user_id":"b"}`, &fakeReplica{}, true, ""},
		{"bad op", `{"op":"x","from_user_id":"a","to_user_id":"b"}`, &fakeReplica{}, false, api.ErrInvalidRequest},
		{"same ids", `{"op":"fyi","from_user_id":"a","to_user_id":"a"}`, &fakeReplica{}, false, api.ErrInvalidRequest},
		{"not found", `{"op":"fyi","from_user_id":"a","to_user_id":"b"}`,
			&fakeReplica{markErr: errs.NewNotFound("x")}, false, api.ErrUserNotFound},
		{"unavailable", `{"op":"fyi","from_user_id":"a","to_user_id":"b"}`,
			&fakeReplica{markErr: errors.New("db down")}, false, api.ErrMergeUnavailable},
	}
	for _, tt := range tests {
		m := &messageHandlerOrchestrator{userMergeNotifier: tt.replica}
		out, err := m.NotifyUserMerge(context.Background(), &mockTransportMessenger{data: []byte(tt.body)})
		if err != nil {
			t.Fatal(err)
		}
		var got api.UserMergeNotifyResponse
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		if got.Success != tt.success || got.Error != tt.wantErr {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}

	m := &messageHandlerOrchestrator{}
	out, _ := m.NotifyUserMerge(context.Background(), &mockTransportMessenger{data: []byte(`{"op":"fyi","from_user_id":"a","to_user_id":"b"}`)})
	var got api.UserMergeNotifyResponse
	_ = json.Unmarshal(out, &got)
	if got.Error != api.ErrMergeUnavailable {
		t.Errorf("no replica: got %+v", got)
	}
}

// blockedReplica answers nothing before its context ends, like a database that
// cannot be reached.
type blockedReplica struct{}

func (blockedReplica) MarkMerge(ctx context.Context, _, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

func (blockedReplica) SubByUsername(ctx context.Context, _ string) (string, bool, error) {
	<-ctx.Done()
	return "", false, ctx.Err()
}

func TestNotifyUserMergeTimeout(t *testing.T) {
	m := NewMessageHandlerOrchestrator(WithUserMergeNotifierForMessageHandler(blockedReplica{})).(*messageHandlerOrchestrator)
	if m.userMergeTimeout != userMergeTimeout {
		t.Fatalf("merge timeout = %v, want %v", m.userMergeTimeout, userMergeTimeout)
	}
	m.userMergeTimeout = 10 * time.Millisecond

	// The deadline only keeps a regression from hanging the test.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := m.NotifyUserMerge(ctx, &mockTransportMessenger{data: []byte(`{"op":"fyi","from_user_id":"a","to_user_id":"b"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var got api.UserMergeNotifyResponse
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Error != api.ErrMergeUnavailable {
		t.Errorf("blocked replica: got %+v", got)
	}
	if ctx.Err() != nil {
		t.Error("the notification was not bounded by its own timeout")
	}
}

func TestUsernameToSubReplicaTimeout(t *testing.T) {
	m := NewMessageHandlerOrchestrator(WithUsernameResolverForMessageHandler(blockedReplica{})).(*messageHandlerOrchestrator)
	if m.usernameLookupTimeout != usernameLookupTimeout {
		t.Fatalf("lookup timeout = %v, want %v", m.usernameLookupTimeout, usernameLookupTimeout)
	}
	m.usernameLookupTimeout = 10 * time.Millisecond

	// The deadline only keeps a regression from hanging the test.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := m.UsernameToSub(ctx, &mockTransportMessenger{data: []byte("jdoe")})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); got != mapUsernameToSub("jdoe") {
		t.Errorf("blocked replica = %q", got)
	}
	if ctx.Err() != nil {
		t.Error("the lookup was not bounded by its own timeout")
	}
}

func TestUsernameToSubReplicaFirst(t *testing.T) {
	replica := &fakeReplica{subs: map[string]string{"jdoe": "auth0|opaque123"}}
	m := &messageHandlerOrchestrator{usernameResolver: replica}
	call := func(name string) string {
		out, err := m.UsernameToSub(context.Background(), &mockTransportMessenger{data: []byte(name)})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := call("jdoe"); got != "auth0|opaque123" {
		t.Errorf("replica hit = %q", got)
	}
	if got := call("other"); got != mapUsernameToSub("other") {
		t.Errorf("replica miss = %q", got)
	}
	replica.subErr = errors.New("db down")
	if got := call("jdoe"); got != mapUsernameToSub("jdoe") {
		t.Errorf("replica error = %q", got)
	}
}
