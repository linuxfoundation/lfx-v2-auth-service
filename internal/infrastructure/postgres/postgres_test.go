// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package postgres

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "not-a-real-password"

// testDSN composes a connection URL the way the service does.
func testDSN(t *testing.T, host, port, sslMode string) string {
	t.Helper()
	t.Setenv(EnvDatabaseURL, "")
	t.Setenv(EnvHost, host)
	t.Setenv(EnvPort, port)
	t.Setenv(EnvUser, "app")
	t.Setenv(EnvPassword, testPassword)
	t.Setenv(EnvDatabase, "auth")
	t.Setenv(EnvSSLMode, sslMode)
	dsn, err := DSNFromEnv()
	require.NoError(t, err)
	require.Contains(t, dsn, testPassword)
	return dsn
}

// closedPort returns a local port that refuses connections.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	return port
}

func TestConnectionErrorsKeepTheCause(t *testing.T) {
	dsn := testDSN(t, "127.0.0.1", closedPort(t), "disable")

	_, err := NewPool(context.Background(), dsn)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	assert.NotContains(t, err.Error(), testPassword)

	err = Migrate(dsn)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	assert.NotContains(t, err.Error(), testPassword)
}

func TestInvalidConfigurationNeverPrintsTheDSN(t *testing.T) {
	dsn := testDSN(t, "db.example.test", "5432", "bogus")

	_, err := NewPool(context.Background(), dsn)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "db.example.test")

	err = Migrate(dsn)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid database configuration")
	assert.NotContains(t, err.Error(), "db.example.test")
}
