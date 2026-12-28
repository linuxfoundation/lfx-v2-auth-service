// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
)

// fakeRepository holds one user. beforeReturn runs after a read has taken its
// copy of the user, so a test can change the user while that read is in flight.
type fakeRepository struct {
	port.UserReaderWriter
	user         model.User
	err          error
	beforeReturn func()
}

func (r *fakeRepository) GetUser(context.Context, *model.User) (*model.User, error) {
	if r.err != nil {
		return nil, r.err
	}
	read := r.user
	if hook := r.beforeReturn; hook != nil {
		r.beforeReturn = nil
		hook()
	}
	return &read, nil
}

func (r *fakeRepository) SearchUser(ctx context.Context, user *model.User, _ string) (*model.User, error) {
	return r.GetUser(ctx, user)
}

func (r *fakeRepository) UpdateUser(_ context.Context, user *model.User) (*model.User, error) {
	if r.err != nil {
		return nil, r.err
	}
	r.user.PrimaryEmail = user.PrimaryEmail
	updated := r.user
	return &updated, nil
}

func (r *fakeRepository) LinkIdentity(context.Context, *model.LinkIdentity) error {
	if r.err != nil {
		return r.err
	}
	r.user.AlternateEmails = []model.Email{{Email: "alt@example.test", Verified: true}}
	return nil
}

func (r *fakeRepository) UnlinkIdentity(context.Context, *model.UnlinkIdentity) error {
	if r.err != nil {
		return r.err
	}
	r.user.AlternateEmails = nil
	return nil
}

// recordingApplier keeps the snapshot of every record it is given.
type recordingApplier struct {
	t       *testing.T
	applied []snapshot
	err     error
}

func (a *recordingApplier) Apply(_ context.Context, change Change) error {
	a.t.Helper()
	require.Equal(a.t, KindUpsert, change.Kind)
	snap, err := parseSnapshot(change.Record)
	require.NoError(a.t, err)
	a.applied = append(a.applied, snap)
	return a.err
}

// newTestMirror returns a mirror whose clock advances one second per reading.
func newTestMirror(t *testing.T) (*Mirror, *fakeRepository, *recordingApplier) {
	t.Helper()
	repository := &fakeRepository{user: model.User{Sub: "sub-1", Username: "jdoe", PrimaryEmail: "old@example.test"}}
	applier := &recordingApplier{t: t}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mirror := &Mirror{UserReaderWriter: repository, applier: applier, now: func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}}
	return mirror, repository, applier
}

func TestMirrorReplicatesLinkAndUnlink(t *testing.T) {
	ctx := context.Background()
	mirror, _, applier := newTestMirror(t)

	link := &model.LinkIdentity{}
	link.User.UserID = "sub-1"
	require.NoError(t, mirror.LinkIdentity(ctx, link))
	unlink := &model.UnlinkIdentity{}
	unlink.User.UserID = "sub-1"
	require.NoError(t, mirror.UnlinkIdentity(ctx, unlink))

	require.Len(t, applier.applied, 2)
	assert.Contains(t, applier.applied[0].verifiedEmails(), "alt@example.test")
	assert.NotContains(t, applier.applied[1].verifiedEmails(), "alt@example.test")
}

func TestMirrorReplicatesASearch(t *testing.T) {
	ctx := context.Background()
	mirror, repository, applier := newTestMirror(t)

	found, err := mirror.SearchUser(ctx, &model.User{PrimaryEmail: "old@example.test"}, "email")
	require.NoError(t, err)
	assert.Equal(t, "sub-1", found.Sub)
	require.Len(t, applier.applied, 1)
	assert.Equal(t, "sub-1", applier.applied[0].Sub)

	repository.err = errors.New("not found")
	_, err = mirror.SearchUser(ctx, &model.User{}, "email")
	require.ErrorIs(t, err, repository.err)
	assert.Len(t, applier.applied, 1)
}

func TestMirrorFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("a failed change is returned and not replicated", func(t *testing.T) {
		mirror, repository, applier := newTestMirror(t)
		repository.err = errors.New("refused")

		require.ErrorIs(t, mirror.LinkIdentity(ctx, &model.LinkIdentity{}), repository.err)
		require.ErrorIs(t, mirror.UnlinkIdentity(ctx, &model.UnlinkIdentity{}), repository.err)
		_, err := mirror.UpdateUser(ctx, &model.User{})
		require.ErrorIs(t, err, repository.err)
		assert.Empty(t, applier.applied)
	})

	t.Run("a replication failure does not fail the request", func(t *testing.T) {
		mirror, _, applier := newTestMirror(t)
		applier.err = errors.New("database down")

		require.NoError(t, mirror.LinkIdentity(ctx, &model.LinkIdentity{}))
		_, err := mirror.UpdateUser(ctx, &model.User{PrimaryEmail: "new@example.test"})
		require.NoError(t, err)
		assert.Len(t, applier.applied, 2)
	})
}

// A read that takes its copy before a change and is applied after it must carry
// the older timestamp, which is what makes the applier ignore it.
func TestMirrorStaleReadIsOlderThanTheChange(t *testing.T) {
	ctx := context.Background()
	mirror, repository, applier := newTestMirror(t)
	repository.beforeReturn = func() {
		_, err := mirror.UpdateUser(ctx, &model.User{PrimaryEmail: "new@example.test"})
		require.NoError(t, err)
	}

	_, err := mirror.GetUser(ctx, &model.User{Username: "jdoe"})
	require.NoError(t, err)

	require.Len(t, applier.applied, 2)
	change, stale := applier.applied[0], applier.applied[1]
	assert.Equal(t, "new@example.test", change.Email)
	assert.Equal(t, "old@example.test", stale.Email)
	assert.True(t, stale.UpdatedAt.Before(change.UpdatedAt), "the stale read must be older than the change")
}

func TestAuth0RecordIncludesLinkedIdentities(t *testing.T) {
	record, ok := auth0Record(&model.User{
		Sub: "sub-1", Username: "jdoe", PrimaryEmail: "jdoe@example.test",
		Identities: []model.Identity{
			{Provider: "google-oauth2", IdentityID: "123", Email: "jdoe@gmail.test", EmailVerified: true, IsSocial: true},
			{Provider: "oauth2", Connection: "gitlab", IdentityID: "456"},
		},
	}, time.Now())
	require.True(t, ok)

	snap, err := parseSnapshot(record)
	require.NoError(t, err)
	linked := snap.linkedIdentities()
	require.Len(t, linked, 2)
	assert.Equal(t, identity{
		Provider: "google-oauth2", Connection: "google-oauth2", ID: "123",
	}, linked["google-oauth2\x00123"])
	assert.Contains(t, string(record), `"profileData":{"email":"jdoe@gmail.test","email_verified":true}`)
	assert.Equal(t, "oauth2", linked["gitlab\x00456"].Provider)
	assert.Equal(t, "jdoe@example.test", snap.primaryEmail())
}
