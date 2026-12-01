// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
)

// userAccountReadTimeout bounds one Management API call of the account read.
const userAccountReadTimeout = 10 * time.Second

// userAccountReader reads users for the account read. It makes the requests
// of the shared reader through a client of its own that never retries: the
// account read promises at most two Management API calls a request, and a
// retry would add calls exactly when Auth0 is failing or throttling.
type userAccountReader struct {
	reader *userReaderWriter
	tokens managementTokenSource
}

// NewUserAccountLookup creates the reader of the account read and the searcher
// of the account search, over one M2M token manager. Neither needs the
// impersonation flow: they authorize no caller.
func NewUserAccountLookup(ctx context.Context, domain string) (port.UserAccountReader, port.UserAccountSearcher, error) {
	manager, err := NewM2MTokenManager(ctx, Config{Domain: domain})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create M2M token manager for user account lookup: %w", err)
	}
	tokens := &requestBoundTokens{source: manager}

	return newUserAccountReader(domain, tokens, nil),
		&userAccountSearch{search: &userSearch{
			domain:     domain,
			tokens:     tokens,
			httpClient: newUserSearchHTTPClient(nil),
		}},
		nil
}

// newUserAccountReader builds the reader. base is the transport under the
// client's instrumentation (nil for the default).
func newUserAccountReader(domain string, tokens managementTokenSource, base http.RoundTripper) *userAccountReader {
	return &userAccountReader{
		reader: &userReaderWriter{
			config: Config{Domain: domain},
			httpClient: httpclient.NewClient(httpclient.Config{
				Timeout:    userAccountReadTimeout,
				MaxRetries: 0,
				Transport:  base,
			}),
			errorResponse: NewErrorResponse(),
		},
		tokens: tokens,
	}
}

// requestBoundTokens hands out the M2M token of the account lookup. The token
// source accepts no context and a fetch can last tokenFetchTimeout, so a
// request waits for the token only as long as its own context lasts.
//
// The requests that wait share one fetch. A fetch that outlives its requests
// is not cancelled: it ends by the token manager's own bound and its token is
// cached for the next request. A request that gave up leaves nothing behind:
// no fetch is ever queued for it.
type requestBoundTokens struct {
	source managementTokenSource

	mu      sync.Mutex
	pending *tokenFetch
}

// tokenFetch is one fetch in progress. token and err are set before done is
// closed.
type tokenFetch struct {
	done  chan struct{}
	token string
	err   error
}

// GetToken returns the M2M token, or the context's error when ctx ends first.
func (t *requestBoundTokens) GetToken(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	t.mu.Lock()
	fetch := t.pending
	if fetch == nil {
		fetch = &tokenFetch{done: make(chan struct{})}
		t.pending = fetch
		go func() {
			fetch.token, fetch.err = t.source.GetToken(context.WithoutCancel(ctx))
			t.mu.Lock()
			t.pending = nil
			t.mu.Unlock()
			close(fetch.done)
		}()
	}
	t.mu.Unlock()

	select {
	case <-fetch.done:
		return fetch.token, fetch.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// withToken sets the M2M token on user, so that the shared reader does not
// fetch one itself, which no deadline would bound.
func (r *userAccountReader) withToken(ctx context.Context, user *model.User) error {
	token, err := r.tokens.GetToken(ctx)
	if err != nil {
		return errors.NewUnexpected("failed to get M2M token", err)
	}
	user.Token = token
	return nil
}

// SearchUser searches Auth0 as the shared reader does, with one request.
func (r *userAccountReader) SearchUser(ctx context.Context, user *model.User, criteria string) (*model.User, error) {
	if err := r.withToken(ctx, user); err != nil {
		return nil, err
	}
	return r.reader.SearchUser(ctx, user, criteria)
}

// GetUser reads the user record as the shared reader does, with one request.
func (r *userAccountReader) GetUser(ctx context.Context, user *model.User) (*model.User, error) {
	if err := r.withToken(ctx, user); err != nil {
		return nil, err
	}
	return r.reader.GetUser(ctx, user)
}
