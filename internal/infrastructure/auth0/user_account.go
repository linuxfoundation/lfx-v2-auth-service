// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
)

// userAccountReader reads users for the account read. It makes its requests
// through a client configured as the client of the user search is, for the two
// things that client does: it never retries, since the account read promises
// at most three Management API calls a request and a retry would add calls
// exactly when Auth0 is failing or throttling; and it records no span, since
// the request URL holds the username or the user ID that is looked up. For the
// same promise its client follows no redirect: a redirect is answered as a
// failure of the request, not with one more request.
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
// client's instrumentation (nil for the default); extra options exist for
// tests.
func newUserAccountReader(domain string, tokens managementTokenSource, base http.RoundTripper, extra ...otelhttp.Option) *userAccountReader {
	clientConfig := userSearchHTTPConfig(base, extra...)
	clientConfig.NoRedirects = true

	return &userAccountReader{
		reader: &userReaderWriter{
			config:        Config{Domain: domain},
			httpClient:    httpclient.NewClient(clientConfig),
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

// quoteLuceneValue renders value as a quoted exact value of an Auth0 search
// query. Inside the quotes only the backslash and the quote need escaping, so
// a value with signs, spaces or words that are query operators stays literal.
//
// It is for exact values only: a "*" inside the quotes is literal, so use
// escapeLucene when a prefix match is wanted.
func quoteLuceneValue(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// SearchUser finds the account that holds user.Username as its LFID, with one
// request. Unlike the shared reader it sends the username as a quoted exact
// value, since the account read accepts any username, and it looks through
// every result for the one whose database identity has that ID: Auth0 matches
// identities.user_id on every identity, so another account's login can match.
func (r *userAccountReader) SearchUser(ctx context.Context, user *model.User, criteria string) (*model.User, error) {
	if criteria != constants.CriteriaTypeUsername {
		return nil, errors.NewValidation(fmt.Sprintf("invalid criteria type: %s", criteria))
	}
	if err := r.withToken(ctx, user); err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("https://%s/api/v2/users?q=%s&search_engine=v3",
		r.reader.config.Domain,
		url.QueryEscape("identities.user_id:"+quoteLuceneValue(user.Username)),
	)

	var users []Auth0User
	statusCode, errCall := httpclient.NewAPIRequest(
		r.reader.httpClient,
		httpclient.WithMethod(http.MethodGet),
		httpclient.WithURL(endpoint),
		httpclient.WithToken(user.Token),
		httpclient.WithDescription("search user account"),
	).Call(ctx, &users)
	if errCall != nil {
		slog.ErrorContext(ctx, "failed to search user account",
			"error", errCall,
			"status_code", statusCode,
		)
		return nil, errors.NewUnexpected("failed to search user", errCall)
	}

	for i := range users {
		for _, identity := range users[i].Identities {
			if identity.Connection == constants.Auth0UsernamePasswordConnection &&
				identityIDString(identity.UserID) == user.Username {
				return users[i].ToUser(), nil
			}
		}
	}
	return nil, errors.NewNotFound("user not found")
}

// GetUser reads the user record as the shared reader does, with one request.
func (r *userAccountReader) GetUser(ctx context.Context, user *model.User) (*model.User, error) {
	if err := r.withToken(ctx, user); err != nil {
		return nil, err
	}
	return r.reader.GetUser(ctx, user)
}

// The account read reports blocks of sign-in, so its reader can read them.
var _ port.UserSignInBlockReader = (*userAccountReader)(nil)

// errSignInBlocksNoAnswer is the failure of a blocks request that got no
// answer, or one that could not be read.
var errSignInBlocksNoAnswer = stderrors.New("no usable answer")

// SignInBlocked reports whether Auth0 holds at least one brute-force
// protection block for the account, with one request: sign-in is blocked after
// failed attempts, for a login identifier of the account and usually for one
// IP address. It asks for the blocks Auth0 enforces now, since a block that is
// not enforced stops nobody from signing in.
//
// Only the number of blocks is read. Each one is decoded into an empty struct,
// so no identifier and no IP address of a block is ever held, returned or
// logged.
//
// The error says what kind of failure it was and nothing more. The request's
// own error is dropped: it carries Auth0's answer, and its text can hold the
// request URL.
func (r *userAccountReader) SignInBlocked(ctx context.Context, user *model.User) (bool, error) {
	if user.UserID == "" {
		return false, errors.NewValidation("user_id is required to read sign-in blocks")
	}
	token, err := r.tokens.GetToken(ctx)
	if err != nil {
		return false, errors.NewUnexpected("failed to get M2M token", err)
	}

	endpoint := fmt.Sprintf("https://%s/api/v2/user-blocks/%s?consider_brute_force_enablement=true",
		r.reader.config.Domain,
		url.PathEscape(user.UserID),
	)

	// A pointer, so that an empty body or a null is told from an answer with
	// no block: the first is not an answer, and must not read as "none".
	var blocks *struct {
		BlockedFor []struct{} `json:"blocked_for"`
	}
	statusCode, errCall := httpclient.NewAPIRequest(
		r.reader.httpClient,
		httpclient.WithMethod(http.MethodGet),
		httpclient.WithURL(endpoint),
		httpclient.WithToken(token),
		httpclient.WithDescription("read user account sign-in blocks"),
	).Call(ctx, &blocks)

	const failed = "failed to read sign-in blocks"
	switch {
	case errCall != nil && ctx.Err() != nil:
		return false, errors.NewUnexpected(failed, ctx.Err())
	case errCall != nil && statusCode > 0:
		return false, errors.NewUnexpected(failed, fmt.Errorf("status code: %d", statusCode))
	case errCall != nil || blocks == nil:
		return false, errors.NewUnexpected(failed, errSignInBlocksNoAnswer)
	}
	return len(blocks.BlockedFor) > 0, nil
}
