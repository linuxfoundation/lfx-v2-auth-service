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
	"golang.org/x/oauth2"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// userRecordTransport answers every request with one response.
type userRecordTransport struct {
	status  int
	body    string
	err     error
	request *http.Request
}

func (t *userRecordTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.request = req
	if t.err != nil {
		return nil, t.err
	}
	return &http.Response{
		StatusCode: t.status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(t.body)),
		Request:    req,
	}, nil
}

// failingTokenSource never yields a token.
type failingTokenSource struct{}

func (failingTokenSource) Token() (*oauth2.Token, error) {
	return nil, io.ErrUnexpectedEOF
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

	// The replica's consumer waits out an unavailable Auth0 or a refused
	// credential and gives up on anything else, so the two must stay apart.
	for name, tt := range map[string]struct {
		transport   userRecordTransport
		unavailable bool
	}{
		"server error":      {userRecordTransport{status: http.StatusInternalServerError, body: "{}"}, true},
		"gateway error":     {userRecordTransport{status: http.StatusServiceUnavailable, body: "{}"}, true},
		"request timeout":   {userRecordTransport{status: http.StatusRequestTimeout, body: "{}"}, true},
		"transport failure": {userRecordTransport{err: io.ErrUnexpectedEOF}, true},
		"client timeout":    {userRecordTransport{err: context.DeadlineExceeded}, true},
		"rejected token":    {userRecordTransport{status: http.StatusUnauthorized, body: "{}"}, true},
		"missing grant":     {userRecordTransport{status: http.StatusForbidden, body: "{}"}, true},
		"bad request":       {userRecordTransport{status: http.StatusBadRequest, body: "{}"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newReader(&tt.transport).ReadUserRecord(ctx, "auth0|1")

			require.Error(t, err)
			var unavailable errors.ServiceUnavailable
			assert.Equal(t, tt.unavailable, stderrors.As(err, &unavailable), "got %T", err)
		})
	}

	t.Run("a token that cannot be fetched is an outage", func(t *testing.T) {
		transport := &userRecordTransport{status: http.StatusOK, body: "{}"}
		reader := newReader(transport)
		reader.config.M2MTokenManager = &TokenManager{tokenSource: failingTokenSource{}}

		_, err := reader.ReadUserRecord(ctx, "auth0|1")

		var unavailable errors.ServiceUnavailable
		assert.True(t, stderrors.As(err, &unavailable), "got %T", err)
		assert.Nil(t, transport.request)
	})

	t.Run("a blank ID is an error", func(t *testing.T) {
		transport := &userRecordTransport{status: http.StatusOK, body: "{}"}
		_, err := newReader(transport).ReadUserRecord(ctx, " ")
		require.Error(t, err)
		assert.Nil(t, transport.request)
	})
}
