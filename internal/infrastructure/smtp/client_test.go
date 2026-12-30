// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package smtp

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientSendEmailFailureLog(t *testing.T) {
	// A listener closed straight away leaves a port that refuses connections.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, listener.Close())

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	c := &client{config: config{Host: host, Port: port}}
	require.Error(t, c.sendEmail(context.Background(), "sender@example.com", "recipient@example.com", []byte("test")))

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
	assert.Equal(t, "failed to send email via SMTP", entry["msg"])
	assert.Equal(t, host, entry["smtp_host"])
	assert.NotContains(t, entry, "host", `"host" is reserved by Datadog for the machine that emitted the line`)
}
