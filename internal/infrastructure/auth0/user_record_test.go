// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	stderrors "errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// userRecordTransport answers every request with one response.
type userRecordTransport struct {
	status  int
	body    string
	request *http.Request
}

func (t *userRecordTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.request = req
	return &http.Response{
		StatusCode: t.status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(t.body)),
		Request:    req,
	}, nil
}

func TestReadUserRecord(t *testing.T) {
	ctx := context.Background()
	newReader := func(transport http.RoundTripper) *UserRecordReader {
		writer := newTestCDPWriter(transport)
		return &UserRecordReader{httpClient: writer.httpClient, config: writer.config}
	}

	t.Run("the record is returned whole", func(t *testing.T) {
		const body = `{"user_id":"auth0|1","identities":[{"user_id":12345678901234567}],"custom":{"a":1}}`
		transport := &userRecordTransport{status: http.StatusOK, body: body}

		record, err := newReader(transport).ReadUserRecord(ctx, "auth0|1")

		require.NoError(t, err)
		assert.Equal(t, body, string(record))
		assert.Equal(t, http.MethodGet, transport.request.Method)
		assert.Equal(t, "/api/v2/users/auth0%7C1", transport.request.URL.EscapedPath())
		assert.Empty(t, transport.request.URL.RawQuery, "every field must be requested")
	})

	t.Run("a missing user and a rate limit keep their type", func(t *testing.T) {
		_, err := newReader(&userRecordTransport{status: http.StatusNotFound, body: "{}"}).ReadUserRecord(ctx, "auth0|1")
		var notFound errors.NotFound
		assert.True(t, stderrors.As(err, &notFound), "got %v", err)

		_, err = newReader(&userRecordTransport{status: http.StatusTooManyRequests, body: "{}"}).ReadUserRecord(ctx, "auth0|1")
		var limited errors.RateLimited
		assert.True(t, stderrors.As(err, &limited), "got %v", err)
	})

	t.Run("other failures and a blank ID are errors", func(t *testing.T) {
		_, err := newReader(&userRecordTransport{status: http.StatusInternalServerError, body: "{}"}).ReadUserRecord(ctx, "auth0|1")
		require.Error(t, err)

		transport := &userRecordTransport{status: http.StatusOK, body: "{}"}
		_, err = newReader(transport).ReadUserRecord(ctx, " ")
		require.Error(t, err)
		assert.Nil(t, transport.request)
	})
}
