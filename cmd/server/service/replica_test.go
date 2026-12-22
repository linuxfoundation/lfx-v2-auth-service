// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/nats"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
)

func TestReadyzWaitsForAConfiguredReplica(t *testing.T) {
	require.Nil(t, activeReplica.Load())
	health := &authService{
		natsReady:    func(context.Context) error { return nil },
		replicaReady: replicaReady,
	}

	t.Setenv(postgres.EnvDatabaseURL, "")
	t.Setenv(postgres.EnvHost, "")
	_, err := health.Readyz(context.Background())
	require.NoError(t, err, "without a database there is no replica to wait for")

	t.Setenv(postgres.EnvHost, "db.example.test")
	_, err = health.Readyz(context.Background())
	require.ErrorIs(t, err, errReplicaNotStarted)
}

// NewAuthService runs before startup connects to NATS, so the check has to look
// the client up on every request rather than keep the one it was created with.
func TestReadyzChecksTheCurrentNATSClient(t *testing.T) {
	t.Setenv(postgres.EnvDatabaseURL, "")
	t.Setenv(postgres.EnvHost, "")
	t.Cleanup(func() { natsClient.Store(nil) })
	health := NewAuthService()

	_, err := health.Readyz(context.Background())
	require.ErrorContains(t, err, "the NATS client has not started")

	natsClient.Store(&nats.NATSClient{})
	_, err = health.Readyz(context.Background())
	require.ErrorContains(t, err, "not connected", "a client set after creation must be checked")
}

func TestProvisioningAuth0ConfigNeedsATenant(t *testing.T) {
	t.Setenv(constants.Auth0TenantEnvKey, "")
	t.Setenv(constants.Auth0DomainEnvKey, "")

	_, err := newProvisioningAuth0Config(context.Background())
	require.ErrorContains(t, err, "Auth0 tenant or domain")
	assert.NotContains(t, err.Error(), "CDP")
}

func TestOnlyTheAuth0RepositoryFeedsTheReplicaFromEvents(t *testing.T) {
	replica := &userReplica{}
	assert.Same(t, replica, eventsReplica(constants.UserRepositoryTypeAuth0, replica))
	for _, repository := range []string{constants.UserRepositoryTypeAuthelia, constants.UserRepositoryTypeMock, ""} {
		assert.Nil(t, eventsReplica(repository, replica), "repository %q", repository)
	}
}

func TestEventsConsumerFailureNamesTheReplica(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	logEventsConsumerFailure(context.Background(), true, "failed", errors.New("no tenant"))
	assert.Contains(t, logs.String(), "the user replica will not receive Auth0 events")
	assert.Contains(t, logs.String(), "no tenant")

	logs.Reset()
	logEventsConsumerFailure(context.Background(), false, "failed", errors.New("no tenant"))
	assert.NotContains(t, logs.String(), "replica")
}
