// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/api"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/converters"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

const (
	replyInvalidRequest    = `{"success":false,"error":"invalid request"}`
	replyUserNotFound      = `{"success":false,"error":"user not found"}`
	replyReadUnavailable   = `{"success":false,"error":"user account read is unavailable"}`
	replySearchUnavailable = `{"success":false,"error":"user account search is unavailable"}`
)

// newAccountHandler builds the handler as the service does, typed so a test
// can reach its limiter and its timeout.
func newAccountHandler(t *testing.T, opts ...MessageHandlerOrchestratorOption) *messageHandlerOrchestrator {
	t.Helper()
	handler, ok := NewMessageHandlerOrchestrator(opts...).(*messageHandlerOrchestrator)
	require.True(t, ok)
	return handler
}

func readUserAccount(t *testing.T, handler *messageHandlerOrchestrator, body string) string {
	t.Helper()
	reply, err := handler.GetUserAccount(context.Background(), &mockTransportMessenger{data: []byte(body)})
	require.NoError(t, err)
	return string(reply)
}

func searchUserAccounts(t *testing.T, handler *messageHandlerOrchestrator, body string) string {
	t.Helper()
	reply, err := handler.SearchUserAccounts(context.Background(), &mockTransportMessenger{data: []byte(body)})
	require.NoError(t, err)
	return string(reply)
}

// accountReader returns a reader whose GetUser returns user and whose other
// methods fail the test.
func accountReader(t *testing.T, user *model.User) *mockUserServiceReader {
	t.Helper()
	return &mockUserServiceReader{
		getUserFunc: func(context.Context, *model.User) (*model.User, error) {
			return user, nil
		},
		searchUserFunc: func(context.Context, *model.User, string) (*model.User, error) {
			t.Error("SearchUser must not be called")
			return nil, fmt.Errorf("unexpected SearchUser call")
		},
		metadataLookupFunc: func(context.Context, string) (*model.User, error) {
			t.Error("MetadataLookup must not be called")
			return nil, fmt.Errorf("unexpected MetadataLookup call")
		},
	}
}

// databaseLoginUser is an account whose primary login is the LF database
// login, with a linked GitHub login and a linked, unverified email.
func databaseLoginUser(blocked bool) *model.User {
	return &model.User{
		UserID:               "auth0|jdoe",
		Username:             "jdoe",
		PrimaryEmail:         "jdoe@example.test",
		PrimaryEmailVerified: true,
		Blocked:              &blocked,
		UserMetadata:         &model.UserMetadata{Name: converters.StringPtr("Jo Doe")},
		Identities: []model.Identity{
			{Provider: "auth0", IdentityID: "jdoe", Connection: "Username-Password-Authentication"},
			{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true, Nickname: "jdoe-gh", Name: "J Doe"},
			{Provider: "email", IdentityID: "abc", Connection: "email", Email: "j.doe@example.test", EmailVerified: false},
		},
	}
}

func accountData(t *testing.T, reply string) api.UserAccount {
	t.Helper()
	var response api.UserAccountReadResponse
	require.NoError(t, json.Unmarshal([]byte(reply), &response))
	require.True(t, response.Success, "reply: %s", reply)
	require.NotNil(t, response.Data, "reply: %s", reply)
	return *response.Data
}

// rawAccountData returns the reply's data as the keys and values that were
// sent, so a test can tell an omitted key from an empty value.
func rawAccountData(t *testing.T, reply string) map[string]json.RawMessage {
	t.Helper()
	var response struct {
		Success bool                       `json:"success"`
		Data    map[string]json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(reply), &response))
	require.True(t, response.Success, "reply: %s", reply)
	require.NotNil(t, response.Data, "reply: %s", reply)
	return response.Data
}

// profileUser is databaseLoginUser with an organization, a job title and a
// country in its profile.
func profileUser() *model.User {
	user := databaseLoginUser(false)
	user.UserMetadata.Organization = converters.StringPtr("Example Corp")
	user.UserMetadata.JobTitle = converters.StringPtr("Engineer")
	user.UserMetadata.Country = converters.StringPtr("Spain")
	return user
}

func TestGetUserAccount_ByUserID_PrimaryDatabaseLogin(t *testing.T) {
	reader := accountReader(t, nil)
	reader.getUserFunc = func(_ context.Context, user *model.User) (*model.User, error) {
		require.Equal(t, "auth0|jdoe", user.UserID)
		// The Authelia adapter reads by Sub.
		require.Equal(t, "auth0|jdoe", user.Sub)
		return databaseLoginUser(false), nil
	}
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

	reply := readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)

	require.JSONEq(t, `{"success":true,"data":{"username":"jdoe","name":"Jo Doe","blocked":false,`+
		`"emails":[{"email":"jdoe@example.test","primary":true,"verified":true},`+
		`{"email":"j.doe@example.test","primary":false,"verified":false}],`+
		`"logins":[{"provider":"github","handle":"jdoe-gh"}]}}`, reply)
	for _, absent := range []string{"J Doe", "4242", "auth0|jdoe", "connection", "is_social"} {
		require.NotContains(t, reply, absent)
	}
}

func TestGetUserAccount_ByUsername_SearchesThenReadsCurrentRecord(t *testing.T) {
	var calls []string
	reader := accountReader(t, nil)
	reader.searchUserFunc = func(_ context.Context, user *model.User, criteria string) (*model.User, error) {
		calls = append(calls, "search")
		require.Equal(t, "jdoe", user.Username)
		require.Equal(t, constants.CriteriaTypeUsername, criteria)
		// The stale snapshot: not blocked.
		notBlocked := false
		return &model.User{UserID: "auth0|jdoe", Blocked: &notBlocked}, nil
	}
	reader.getUserFunc = func(_ context.Context, user *model.User) (*model.User, error) {
		calls = append(calls, "get")
		require.Equal(t, "auth0|jdoe", user.UserID)
		return databaseLoginUser(true), nil
	}
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

	account := accountData(t, readUserAccount(t, handler, `{"username":"jdoe"}`))

	require.NotNil(t, account.Blocked)
	require.True(t, *account.Blocked)
	require.Equal(t, []string{"search", "get"}, calls)
}

func TestGetUserAccount_TwoDotInputsAreNeverTokens(t *testing.T) {
	// A username is read as what it is, whatever it holds: two dots, the signs
	// and words of a search query, or the spaces of a username issued long ago.
	usernames := []string{
		"first.middle.last",
		"a b",
		`x" OR identities.connection:email`,
		"a:b",
		"a*",
		"-alice",
		"AND",
		"josé@example",
	}
	for _, username := range usernames {
		t.Run("username "+username, func(t *testing.T) {
			var searched string
			record := &model.User{UserID: "auth0|x", Username: username}
			reader := accountReader(t, record)
			reader.searchUserFunc = func(_ context.Context, user *model.User, _ string) (*model.User, error) {
				searched = user.Username
				return record, nil
			}
			handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

			body, err := json.Marshal(api.UserAccountReadRequest{Username: username})
			require.NoError(t, err)
			accountData(t, readUserAccount(t, handler, string(body)))
			require.Equal(t, username, searched)
		})
	}

	t.Run("user id", func(t *testing.T) {
		var read string
		reader := accountReader(t, nil)
		reader.getUserFunc = func(_ context.Context, user *model.User) (*model.User, error) {
			read = user.UserID
			return &model.User{UserID: "auth0|first.middle.last"}, nil
		}
		handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

		accountData(t, readUserAccount(t, handler, `{"user_id":"auth0|first.middle.last"}`))
		require.Equal(t, "auth0|first.middle.last", read)
	})
}

func TestGetUserAccount_PrimarySocialLoginTakesRootProfile(t *testing.T) {
	blocked := false
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, &model.User{
		UserID:               "github|4242",
		Username:             "",
		Nickname:             "jdoe-gh",
		PrimaryEmail:         "jdoe@example.test",
		PrimaryEmailVerified: false,
		Blocked:              &blocked,
		Identities: []model.Identity{
			{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true},
			{Provider: "auth0", IdentityID: "jdoe", Connection: "Username-Password-Authentication", Email: "other@example.test", EmailVerified: true},
		},
	})))

	reply := readUserAccount(t, handler, `{"user_id":"github|4242"}`)

	// The linked database login gives the username; its own email is not listed.
	require.JSONEq(t, `{"success":true,"data":{"username":"jdoe","blocked":false,`+
		`"emails":[{"email":"jdoe@example.test","primary":true,"verified":false}],`+
		`"logins":[{"provider":"github","handle":"jdoe-gh"}]}}`, reply)
}

func TestGetUserAccount_BlockedOmittedWhenBackendHasNone(t *testing.T) {
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, &model.User{UserID: "sub-1"})))

	reply := readUserAccount(t, handler, `{"user_id":"sub-1"}`)

	require.NotContains(t, reply, `"blocked"`)
	require.Contains(t, reply, `"emails":[]`)
	require.Contains(t, reply, `"logins":[]`)
}

func TestGetUserAccount_NotFound(t *testing.T) {
	found := func(context.Context, *model.User, string) (*model.User, error) {
		return &model.User{UserID: "auth0|jdoe"}, nil
	}
	missing := func(context.Context, *model.User) (*model.User, error) {
		return nil, errors.NewNotFound("The user does not exist.")
	}

	tests := []struct {
		name   string
		body   string
		search func(context.Context, *model.User, string) (*model.User, error)
		get    func(context.Context, *model.User) (*model.User, error)
	}{
		{
			name: "by username, the search finds no account",
			body: `{"username":"jdoe"}`,
			search: func(context.Context, *model.User, string) (*model.User, error) {
				return nil, errors.NewNotFound("user not found")
			},
		},
		{name: "by username, the read finds no account", body: `{"username":"jdoe"}`, search: found, get: missing},
		{
			// The login was unlinked between the search and the read.
			name:   "by username, the record that is read no longer holds the username",
			body:   `{"username":"jdoe"}`,
			search: found,
			get: func(context.Context, *model.User) (*model.User, error) {
				return &model.User{
					UserID:       "github|4242",
					PrimaryEmail: "other@example.test",
					Identities:   []model.Identity{{Provider: "github", IdentityID: "4242", Connection: "github"}},
				}, nil
			},
		},
		{name: "by user id", body: `{"user_id":"auth0|jdoe"}`, get: missing},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := accountReader(t, nil)
			if tt.search != nil {
				reader.searchUserFunc = tt.search
			}
			if tt.get != nil {
				reader.getUserFunc = tt.get
			}
			handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

			require.Equal(t, replyUserNotFound, readUserAccount(t, handler, tt.body))
		})
	}
}

func TestGetUserAccount_Unavailable(t *testing.T) {
	tests := []struct {
		name      string
		searchErr error
		getErr    error
		noReader  bool
	}{
		{name: "search throttled", searchErr: errors.NewUnexpected("failed to search user", fmt.Errorf("upstream returned status 429"))},
		{name: "read throttled", getErr: errors.NewUnexpected("Too Many Requests")},
		{name: "read refuses the id", getErr: errors.NewValidation("bad id auth0|jdoe")},
		{name: "read forbidden", getErr: errors.NewForbidden("x")},
		{name: "deadline passed", getErr: context.DeadlineExceeded},
		{name: "no reader", noReader: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts []MessageHandlerOrchestratorOption
			if !tt.noReader {
				reader := accountReader(t, nil)
				reader.searchUserFunc = func(context.Context, *model.User, string) (*model.User, error) {
					return &model.User{UserID: "auth0|jdoe"}, tt.searchErr
				}
				reader.getUserFunc = func(context.Context, *model.User) (*model.User, error) {
					return nil, tt.getErr
				}
				opts = append(opts, WithUserReaderForMessageHandler(reader))
			}
			handler := newAccountHandler(t, opts...)

			reply := readUserAccount(t, handler, `{"username":"jdoe"}`)

			require.Equal(t, replyReadUnavailable, reply)
			for _, absent := range []string{"429", "jdoe", "Too Many"} {
				require.NotContains(t, reply, absent)
			}
		})
	}
}

func TestGetUserAccount_InvalidRequest(t *testing.T) {
	bodies := []string{
		``,
		`not json`,
		`{}`,
		`{"user_id":"auth0|jdoe","username":"jdoe"}`,
		`{"username":"   "}`,
		`{"username":"a\tb"}`,
		`{"username":"a\u0000b"}`,
		`{"username":"` + strings.Repeat("a", 129) + `"}`,
		`{"user_id":"auth0|j doe"}`,
		`{"user_id":"` + strings.Repeat("a", 256) + `"}`,
		`{"user":{"auth_token":"auth0|jdoe"}}`,
		`{"user_id":"auth0|j\u0000doe"}`,
		`{"user_id":"."}`,
		`{"user_id":".."}`,
		`{"user_id":"by-private-marker"}`,
		// A key that is present counts as a field that is set.
		`{"user_id":"","username":"jdoe"}`,
		`{"user_id":"auth0|jdoe","username":""}`,
		`{"user_id":null,"username":"jdoe"}`,
		`{"username":null}`,
		`{"username":42}`,
		// A byte that is not UTF-8: the decoder would repair it into a valid ID.
		"{\"user_id\":\"auth0|j\xffdoe\"}",
	}

	for _, body := range bodies {
		t.Run(body, func(t *testing.T) {
			reader := accountReader(t, nil)
			reader.getUserFunc = func(context.Context, *model.User) (*model.User, error) {
				t.Error("GetUser must not be called")
				return nil, fmt.Errorf("unexpected GetUser call")
			}
			handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

			require.Equal(t, replyInvalidRequest, readUserAccount(t, handler, body))
			require.True(t, handler.userAccountLimiter.full.IsZero(), "an invalid request must take no token")
		})
	}
}

func TestGetUserAccount_LogsNoIdentifier(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	record := &model.User{
		UserID:       "auth0|jdoe.unique-marker",
		PrimaryEmail: "mail-marker@example.test",
		UserMetadata: &model.UserMetadata{
			Organization: converters.StringPtr("organization-marker"),
			JobTitle:     converters.StringPtr("title-marker"),
			Country:      converters.StringPtr("country-marker"),
		},
		Identities: []model.Identity{
			{Provider: "auth0", IdentityID: "jdoe.unique-marker", Connection: "Username-Password-Authentication"},
			{Provider: "github", IdentityID: "4242", Connection: "github", Nickname: "handle-marker"},
		},
	}
	reader := accountReader(t, record)
	reader.searchUserFunc = func(context.Context, *model.User, string) (*model.User, error) {
		return &model.User{UserID: record.UserID}, nil
	}
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

	found := readUserAccount(t, handler, `{"username":"jdoe.unique-marker"}`)
	for _, sent := range []string{"handle-marker", "organization-marker", "title-marker", "country-marker"} {
		require.Contains(t, found, sent)
	}

	reader.searchUserFunc = func(context.Context, *model.User, string) (*model.User, error) {
		return nil, errors.NewUnexpected("failed to search user", fmt.Errorf("upstream returned status 503"))
	}
	require.Equal(t, replyReadUnavailable, readUserAccount(t, handler, `{"username":"jdoe.unique-marker"}`))

	got := logs.String()
	for _, absent := range []string{"jdoe.unique-marker", "handle-marker", "mail-marker", "organization-marker", "title-marker", "country-marker"} {
		require.NotContains(t, got, absent)
	}
	require.Contains(t, got, `"level":"INFO","msg":"user account read","by":"username","outcome":"found","identities":2`)
	// A provider failure is a fault; its error value is logged, as the adapter gave it.
	require.Contains(t, got, `"level":"ERROR","msg":"user account read","by":"username","outcome":"unavailable","error":"failed to search user: upstream returned status 503"`)
}

func TestGetUserAccount_BoundsTheProviderCalls(t *testing.T) {
	called := false
	reader := accountReader(t, nil)
	reader.getUserFunc = func(ctx context.Context, _ *model.User) (*model.User, error) {
		called = true
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.InDelta(t, float64(10*time.Second), float64(time.Until(deadline)), float64(2*time.Second))
		return &model.User{UserID: "auth0|jdoe"}, nil
	}
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

	accountData(t, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`))
	require.True(t, called)
}

// The deadline is the handler's own: with an identity provider that never
// answers, both subjects reply unavailable when it passes, and the wait for a
// token counts towards it.
func TestUserAccountLookup_ProviderNeverAnswers(t *testing.T) {
	var deadlines []time.Time
	reader := accountReader(t, nil)
	reader.getUserFunc = func(ctx context.Context, _ *model.User) (*model.User, error) {
		deadline, _ := ctx.Deadline()
		deadlines = append(deadlines, deadline)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	handler := newAccountHandler(t,
		WithUserReaderForMessageHandler(reader),
		WithUserAccountSearcherForMessageHandler(&mockAccountSearcher{block: true}),
	)
	handler.userAccountTimeout = 40 * time.Millisecond

	start := time.Now()
	require.Equal(t, replyReadUnavailable, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`))
	require.Equal(t, replySearchUnavailable, searchUserAccounts(t, handler, `{"query":"jo doe"}`))

	// A request that first waits for a token has that much less for the provider.
	handler.userAccountLimiter.full = time.Now().Add(userAccountRateBurst * time.Second)
	handler.userAccountLimiter.sleep = func(ctx context.Context, _ time.Duration) bool {
		return sleepContext(ctx, 20*time.Millisecond)
	}
	waited := time.Now()
	require.Equal(t, replyReadUnavailable, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`))

	require.Len(t, deadlines, 2)
	require.WithinDuration(t, waited.Add(40*time.Millisecond), deadlines[1], 15*time.Millisecond)
	require.Less(t, time.Since(start), 5*time.Second)
}

// signInBlockReader is an account reader whose backend can say whether sign-in
// to an account is blocked. It counts the times it is asked.
type signInBlockReader struct {
	*mockUserServiceReader
	signInBlocked func(ctx context.Context, user *model.User) (bool, error)
	asked         int
}

func (r *signInBlockReader) SignInBlocked(ctx context.Context, user *model.User) (bool, error) {
	r.asked++
	return r.signInBlocked(ctx, user)
}

// The account read asks the reader that read the record whether sign-in is
// blocked, once, with that record, and returns the answer as sign_in_blocked.
// A failure to answer leaves the field out and fails nothing.
func TestGetUserAccount_SignInBlocked(t *testing.T) {
	const account = `"username":"jdoe","name":"Jo Doe","blocked":false,` +
		`"emails":[{"email":"jdoe@example.test","primary":true,"verified":true},` +
		`{"email":"j.doe@example.test","primary":false,"verified":false}],` +
		`"logins":[{"provider":"github","handle":"jdoe-gh"}]`

	tests := []struct {
		name      string
		blocked   bool
		err       error
		wantReply string
	}{
		{name: "blocked", blocked: true, wantReply: `{"success":true,"data":{"sign_in_blocked":true,` + account + `}}`},
		{name: "not blocked", blocked: false, wantReply: `{"success":true,"data":{"sign_in_blocked":false,` + account + `}}`},
		{
			name:      "not known",
			err:       errors.NewUnexpected("failed to read sign-in blocks", fmt.Errorf("status code: 503")),
			wantReply: `{"success":true,"data":{` + account + `}}`,
		},
	}

	for _, tt := range tests {
		for _, body := range []string{`{"user_id":"auth0|jdoe"}`, `{"username":"jdoe"}`} {
			t.Run(tt.name+" "+body, func(t *testing.T) {
				var logs bytes.Buffer
				previous := slog.Default()
				slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
				t.Cleanup(func() { slog.SetDefault(previous) })

				var calls []string
				reader := &signInBlockReader{mockUserServiceReader: accountReader(t, nil)}
				reader.searchUserFunc = func(context.Context, *model.User, string) (*model.User, error) {
					calls = append(calls, "search")
					return &model.User{UserID: "auth0|jdoe"}, nil
				}
				reader.getUserFunc = func(context.Context, *model.User) (*model.User, error) {
					calls = append(calls, "read")
					return databaseLoginUser(false), nil
				}
				reader.signInBlocked = func(ctx context.Context, user *model.User) (bool, error) {
					calls = append(calls, "blocks")
					// The record that was read, within the request's deadline.
					require.Equal(t, "auth0|jdoe", user.UserID)
					require.Len(t, user.Identities, 3)
					deadline, ok := ctx.Deadline()
					require.True(t, ok)
					require.InDelta(t, float64(10*time.Second), float64(time.Until(deadline)), float64(2*time.Second))
					return tt.blocked, tt.err
				}
				handler := newAccountHandler(t, WithUserAccountReaderForMessageHandler(reader))

				reply := readUserAccount(t, handler, body)

				require.JSONEq(t, tt.wantReply, reply)
				require.Equal(t, tt.err != nil, !strings.Contains(reply, "sign_in_blocked"))
				want := []string{"read", "blocks"}
				if strings.Contains(body, "username") {
					want = []string{"search", "read", "blocks"}
				}
				require.Equal(t, want, calls)
				// One take of the token bucket, whatever the read asks of the provider.
				require.WithinDuration(t, time.Now().Add(time.Second), handler.userAccountLimiter.full, 500*time.Millisecond)

				got := logs.String()
				require.Contains(t, got, `"msg":"user account read"`)
				require.Contains(t, got, `"outcome":"found"`)
				if tt.err == nil {
					require.NotContains(t, got, `"level":"WARN"`)
					return
				}
				require.Equal(t, 1, strings.Count(got, `"level":"WARN"`))
				require.Contains(t, got, `"level":"WARN","msg":"user account sign-in block is not known","error":"failed to read sign-in blocks: status code: 503"}`)
				require.NotContains(t, got, "jdoe")
			})
		}
	}
}

// The provider is asked for the blocks of an account that was read, and of no
// other: not when the request is refused, the account is missing or the read
// failed.
func TestGetUserAccount_SignInBlockedNotAskedWithoutAnAccount(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		search    func(context.Context, *model.User, string) (*model.User, error)
		read      func(context.Context, *model.User) (*model.User, error)
		noToken   bool
		wantReply string
	}{
		{name: "an invalid request", body: `{}`, wantReply: replyInvalidRequest},
		{name: "no token in the bucket", body: `{"user_id":"auth0|jdoe"}`, noToken: true, wantReply: replyReadUnavailable},
		{
			name: "the search finds no account",
			body: `{"username":"jdoe"}`,
			search: func(context.Context, *model.User, string) (*model.User, error) {
				return nil, errors.NewNotFound("user not found")
			},
			wantReply: replyUserNotFound,
		},
		{
			name: "the search fails",
			body: `{"username":"jdoe"}`,
			search: func(context.Context, *model.User, string) (*model.User, error) {
				return nil, errors.NewUnexpected("failed to search user")
			},
			wantReply: replyReadUnavailable,
		},
		{
			name: "the record is missing",
			body: `{"user_id":"auth0|jdoe"}`,
			read: func(context.Context, *model.User) (*model.User, error) {
				return nil, errors.NewNotFound("user not found")
			},
			wantReply: replyUserNotFound,
		},
		{
			name: "the read fails",
			body: `{"user_id":"auth0|jdoe"}`,
			read: func(context.Context, *model.User) (*model.User, error) {
				return nil, errors.NewUnexpected("failed to get user")
			},
			wantReply: replyReadUnavailable,
		},
		{
			name: "the record no longer holds the username",
			body: `{"username":"jdoe"}`,
			search: func(context.Context, *model.User, string) (*model.User, error) {
				return &model.User{UserID: "auth0|jdoe"}, nil
			},
			read: func(context.Context, *model.User) (*model.User, error) {
				return &model.User{UserID: "auth0|jdoe", Username: "another"}, nil
			},
			wantReply: replyUserNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &signInBlockReader{mockUserServiceReader: accountReader(t, nil)}
			if tt.search != nil {
				reader.searchUserFunc = tt.search
			}
			reader.getUserFunc = tt.read
			reader.signInBlocked = func(context.Context, *model.User) (bool, error) {
				t.Error("the blocks must not be asked for")
				return false, nil
			}
			handler := newAccountHandler(t, WithUserAccountReaderForMessageHandler(reader))
			if tt.noToken {
				handler.userAccountLimiter.full = time.Now().Add(time.Hour)
			}

			require.Equal(t, tt.wantReply, readUserAccount(t, handler, tt.body))
			require.Zero(t, reader.asked)
		})
	}
}

// A backend with no such state has a reader that cannot be asked: Authelia and
// the mock. The field is then absent, and nothing is logged about it.
func TestGetUserAccount_SignInBlockedOmittedWhenBackendHasNone(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	for name, opt := range map[string]MessageHandlerOrchestratorOption{
		"the shared reader": WithUserReaderForMessageHandler(accountReader(t, databaseLoginUser(false))),
		"an account reader": WithUserAccountReaderForMessageHandler(accountReader(t, databaseLoginUser(false))),
		"a blocked account": WithUserReaderForMessageHandler(accountReader(t, databaseLoginUser(true))),
	} {
		t.Run(name, func(t *testing.T) {
			reply := readUserAccount(t, newAccountHandler(t, opt), `{"user_id":"sub-1"}`)

			accountData(t, reply)
			require.NotContains(t, reply, "sign_in_blocked")
		})
	}
	require.NotContains(t, logs.String(), "sign-in block")
}

// The blocks request runs inside the deadline of the read. When the identity
// provider reads the account and then never answers about its blocks, the
// reply is the account, without the field, when the deadline passes: by user
// ID, where the blocks request is the second to the provider, and by
// username, where it is the third. A wait for a token of the bucket is inside
// that deadline too, not added to it.
func TestUserAccountLookup_SignInBlocksNeverAnswered(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		waitsFirst  bool
		wantStalled []string
	}{
		{name: "by user ID", body: `{"user_id":"auth0|jdoe"}`, wantStalled: []string{"read", "blocks"}},
		{name: "by username", body: `{"username":"jdoe"}`, wantStalled: []string{"search", "read", "blocks"}},
		{name: "by username, after a wait for a token", body: `{"username":"jdoe"}`, waitsFirst: true, wantStalled: []string{"search", "read", "blocks"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			var deadlines []time.Time
			called := func(ctx context.Context, call string) {
				deadline, ok := ctx.Deadline()
				require.True(t, ok)
				calls = append(calls, call)
				deadlines = append(deadlines, deadline)
			}
			reader := &signInBlockReader{mockUserServiceReader: accountReader(t, nil)}
			reader.searchUserFunc = func(ctx context.Context, _ *model.User, _ string) (*model.User, error) {
				called(ctx, "search")
				return &model.User{UserID: "auth0|jdoe"}, nil
			}
			reader.getUserFunc = func(ctx context.Context, _ *model.User) (*model.User, error) {
				called(ctx, "read")
				return databaseLoginUser(false), nil
			}
			reader.signInBlocked = func(ctx context.Context, _ *model.User) (bool, error) {
				called(ctx, "blocks")
				<-ctx.Done()
				return false, errors.NewUnexpected("failed to read sign-in blocks", ctx.Err())
			}
			handler := newAccountHandler(t, WithUserAccountReaderForMessageHandler(reader))
			handler.userAccountTimeout = 60 * time.Millisecond
			if tt.waitsFirst {
				handler.userAccountLimiter.full = time.Now().Add(userAccountRateBurst * time.Second)
				handler.userAccountLimiter.sleep = func(ctx context.Context, _ time.Duration) bool {
					return sleepContext(ctx, 20*time.Millisecond)
				}
			}

			start := time.Now()
			reply := readUserAccount(t, handler, tt.body)
			elapsed := time.Since(start)

			require.GreaterOrEqual(t, elapsed, 60*time.Millisecond)
			require.Less(t, elapsed, 5*time.Second)
			require.Equal(t, "jdoe", accountData(t, reply).Username)
			require.Len(t, accountData(t, reply).Emails, 2)
			require.NotContains(t, reply, "sign_in_blocked")
			require.Equal(t, tt.wantStalled, calls)
			require.Equal(t, 1, reader.asked)
			// One deadline for the whole request, set when it started: every
			// call has it, and the blocks request gets what the others left.
			for _, deadline := range deadlines {
				require.Equal(t, deadlines[0], deadline)
			}
			require.WithinDuration(t, start.Add(60*time.Millisecond), deadlines[0], 15*time.Millisecond)
		})
	}
}

// A backend can serve the account read through a reader of its own, which then
// takes the place of the shared one.
func TestGetUserAccount_UsesTheAccountReader(t *testing.T) {
	shared := accountReader(t, nil)
	shared.getUserFunc = func(context.Context, *model.User) (*model.User, error) {
		t.Error("the shared reader must not be called")
		return nil, fmt.Errorf("unexpected GetUser call")
	}
	handler := newAccountHandler(t,
		WithUserReaderForMessageHandler(shared),
		WithUserAccountReaderForMessageHandler(accountReader(t, &model.User{UserID: "auth0|jdoe", Username: "jdoe"})),
	)

	require.Equal(t, "jdoe", accountData(t, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)).Username)
}

func TestGetUserAccount_Fields(t *testing.T) {
	lfLogin := model.Identity{Provider: "auth0", IdentityID: "jdoe", Connection: "Username-Password-Authentication"}
	githubLogin := model.Identity{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true, Nickname: "jdoe-gh", Name: "Login Name"}

	tests := []struct {
		name string
		user *model.User
		// want is the reply's data, compared as JSON.
		want   string
		absent []string
	}{
		{
			name: "a GitHub login and a Google login",
			user: &model.User{UserID: "auth0|jdoe", Identities: []model.Identity{
				lfLogin,
				githubLogin,
				{Provider: "google-oauth2", IdentityID: "g-1", Connection: "google-oauth2", IsSocial: true, Nickname: "jdoe.google", Email: "google@example.test", EmailVerified: true},
			}},
			want:   `{"username":"jdoe","emails":[],"logins":[{"provider":"github","handle":"jdoe-gh"},{"provider":"google-oauth2"}]}`,
			absent: []string{"jdoe.google", "google@example.test"},
		},
		{
			name: "a linked GitHub login with no nickname has no handle",
			user: &model.User{UserID: "auth0|jdoe", Nickname: "root-nickname", Identities: []model.Identity{
				lfLogin,
				{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true},
			}},
			want:   `{"username":"jdoe","emails":[],"logins":[{"provider":"github"}]}`,
			absent: []string{"root-nickname"},
		},
		{
			name: "a generic OAuth2 login is named by its connection",
			user: &model.User{UserID: "auth0|jdoe", Identities: []model.Identity{
				lfLogin,
				{Provider: "oauth2", IdentityID: "gitlab|77", Connection: "gitlab", IsSocial: true, Nickname: "jdoe-gl"},
			}},
			want:   `{"username":"jdoe","emails":[],"logins":[{"provider":"gitlab"}]}`,
			absent: []string{"jdoe-gl", "oauth2"},
		},
		{
			name: "the name is the profile's, not a login's",
			user: &model.User{
				UserID:       "github|4242",
				UserMetadata: &model.UserMetadata{Name: converters.StringPtr("Jo Doe")},
				Identities:   []model.Identity{{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true, Name: "Login Name"}, lfLogin},
			},
			want:   `{"username":"jdoe","name":"Jo Doe","emails":[],"logins":[{"provider":"github"}]}`,
			absent: []string{"Login Name"},
		},
		{
			name: "primary also linked: record unverified, linked email verified",
			user: &model.User{UserID: "auth0|jdoe", PrimaryEmail: "jdoe@example.test", Identities: []model.Identity{
				lfLogin,
				{Provider: "email", IdentityID: "a", Connection: "email", Email: "JDoe@Example.test", EmailVerified: true},
			}},
			want: `{"username":"jdoe","emails":[{"email":"jdoe@example.test","primary":true,"verified":true}],"logins":[]}`,
		},
		{
			name: "primary also linked: record verified, linked email unverified",
			user: &model.User{UserID: "auth0|jdoe", PrimaryEmail: "jdoe@example.test", PrimaryEmailVerified: true, Identities: []model.Identity{
				lfLogin,
				{Provider: "email", IdentityID: "a", Connection: "email", Email: "JDoe@Example.test"},
			}},
			want: `{"username":"jdoe","emails":[{"email":"jdoe@example.test","primary":true,"verified":true}],"logins":[]}`,
		},
		{
			name: "primary also linked: neither verified",
			user: &model.User{UserID: "auth0|jdoe", PrimaryEmail: "jdoe@example.test", Identities: []model.Identity{
				lfLogin,
				{Provider: "email", IdentityID: "a", Connection: "email", Email: "JDoe@Example.test"},
				{Provider: "email", IdentityID: "b", Connection: "email", Email: "other@example.test", EmailVerified: true},
			}},
			want: `{"username":"jdoe","emails":[{"email":"jdoe@example.test","primary":true,"verified":false},` +
				`{"email":"other@example.test","primary":false,"verified":true}],"logins":[]}`,
		},
		{
			// On Auth0 such a record's own username is the social login's.
			name: "a primary social login and no LF login has no username",
			user: &model.User{UserID: "github|4242", Username: "social-handle", Identities: []model.Identity{
				{Provider: "github", IdentityID: "4242", Connection: "github", IsSocial: true, Nickname: "jdoe-gh"},
			}},
			want:   `{"emails":[],"logins":[{"provider":"github","handle":"jdoe-gh"}]}`,
			absent: []string{"social-handle"},
		},
		{
			name: "a record with no LF identity keeps its own username",
			user: &model.User{UserID: "sub-1", Username: "jdoe", Identities: []model.Identity{
				{Provider: "github", IdentityID: "4242", IsSocial: true, Nickname: "jdoe-gh"},
			}},
			want: `{"username":"jdoe","emails":[],"logins":[{"provider":"github","handle":"jdoe-gh"}]}`,
		},
		{
			name: "no primary email",
			user: &model.User{UserID: "auth0|jdoe", Identities: []model.Identity{
				lfLogin,
				{Provider: "email", IdentityID: "a", Connection: "email", Email: "linked@example.test", EmailVerified: true},
			}},
			want: `{"username":"jdoe","emails":[{"email":"linked@example.test","primary":false,"verified":true}],"logins":[]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, tt.user)))

			reply := readUserAccount(t, handler, `{"user_id":"`+tt.user.UserID+`"}`)

			require.JSONEq(t, `{"success":true,"data":`+tt.want+`}`, reply)
			for _, absent := range tt.absent {
				require.NotContains(t, reply, absent)
			}
			// At most one email is the primary, and it is the first.
			for i, email := range accountData(t, reply).Emails {
				require.Equal(t, i == 0 && tt.user.PrimaryEmail != "", email.Primary)
			}
		})
	}
}

// The addresses of the account read are those of user_emails.read for the same
// record, and no other.
func TestGetUserAccount_EmailsMatchUserEmailsRead(t *testing.T) {
	reader := &mockUserServiceReader{
		getUserFunc: func(context.Context, *model.User) (*model.User, error) {
			return &model.User{
				UserID:               "auth0|jdoe",
				PrimaryEmail:         "jdoe@example.test",
				PrimaryEmailVerified: true,
				AlternateEmails:      []model.Email{{Email: "alternate-field@example.test", Verified: true}},
				Identities: []model.Identity{
					{Provider: "auth0", IdentityID: "jdoe", Connection: "Username-Password-Authentication", Email: "database@example.test", EmailVerified: true},
					{Provider: "email", IdentityID: "a", Connection: "email", Email: "JDoe@Example.test", EmailVerified: true},
					{Provider: "email", IdentityID: "b", Connection: "email", Email: "linked@example.test", EmailVerified: true},
					{Provider: "email", IdentityID: "c", Connection: "email", Email: "unverified@example.test"},
					{Provider: "github", IdentityID: "4242", Connection: "github", Email: "github@example.test", EmailVerified: true},
				},
			}, nil
		},
	}
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

	emailsReply, err := handler.GetUserEmails(context.Background(),
		&mockTransportMessenger{data: []byte(`{"user":{"auth_token":"auth0|jdoe"}}`)})
	require.NoError(t, err)
	var userEmails struct {
		Data struct {
			PrimaryEmail    string        `json:"primary_email"`
			AlternateEmails []model.Email `json:"alternate_emails"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(emailsReply, &userEmails))

	// Addresses are compared without case, as the service compares them.
	fromUserEmails := map[string]bool{strings.ToLower(userEmails.Data.PrimaryEmail): true}
	for _, alternate := range userEmails.Data.AlternateEmails {
		fromUserEmails[strings.ToLower(alternate.Email)] = true
	}
	fromAccount := map[string]bool{}
	for _, email := range accountData(t, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)).Emails {
		fromAccount[strings.ToLower(email.Email)] = true
	}

	require.Len(t, fromAccount, 3)
	require.Equal(t, fromUserEmails, fromAccount)
}

// The reply carries the organization, the job title and the country of the
// account's profile.
func TestGetUserAccount_ProfileFields(t *testing.T) {
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, profileUser())))

	reply := readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)

	require.JSONEq(t, `{"success":true,"data":{"username":"jdoe","name":"Jo Doe",`+
		`"organization":"Example Corp","job_title":"Engineer","country":"Spain","blocked":false,`+
		`"emails":[{"email":"jdoe@example.test","primary":true,"verified":true},`+
		`{"email":"j.doe@example.test","primary":false,"verified":false}],`+
		`"logins":[{"provider":"github","handle":"jdoe-gh"}]}}`, reply)
}

// A profile value that is missing, empty or only white space sends no key, and
// a value is sent without the white space around it.
func TestGetUserAccount_ProfileFieldsOmittedWhenBlank(t *testing.T) {
	fields := map[string]func(*model.UserMetadata, *string){
		"organization": func(metadata *model.UserMetadata, value *string) { metadata.Organization = value },
		"job_title":    func(metadata *model.UserMetadata, value *string) { metadata.JobTitle = value },
		"country":      func(metadata *model.UserMetadata, value *string) { metadata.Country = value },
	}
	read := func(t *testing.T, set func(*model.UserMetadata, *string), value *string) (string, map[string]json.RawMessage) {
		t.Helper()
		user := databaseLoginUser(false)
		set(user.UserMetadata, value)
		handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, user)))
		reply := readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)
		return reply, rawAccountData(t, reply)
	}

	blanks := map[string]*string{
		"is nil":                   nil,
		"is empty":                 converters.StringPtr(""),
		"is spaces":                converters.StringPtr("   "),
		"is tabs and line breaks":  converters.StringPtr("\t\r\n"),
		"is a no-break space only": converters.StringPtr("\u00a0"),
	}
	for key, set := range fields {
		for name, blank := range blanks {
			t.Run(key+" "+name, func(t *testing.T) {
				reply, data := read(t, set, blank)

				require.NotContains(t, data, key)
				for other := range fields {
					require.NotContains(t, reply, `"`+other+`"`)
				}
			})
		}

		t.Run(key+" has white space around it", func(t *testing.T) {
			_, data := read(t, set, converters.StringPtr("\t Example  Corp \n"))

			// Only the white space around the value goes: the rest is kept.
			require.JSONEq(t, `"Example  Corp"`, string(data[key]))
			for other := range fields {
				if other != key {
					require.NotContains(t, data, other)
				}
			}
		})
	}

	t.Run("no profile at all", func(t *testing.T) {
		user := databaseLoginUser(false)
		user.UserMetadata = nil
		handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, user)))

		data := rawAccountData(t, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`))

		for key := range fields {
			require.NotContains(t, data, key)
		}
	})
}

// Of the profile, the reply holds the name, the organization, the job title
// and the country, and nothing else, whatever the record holds.
func TestGetUserAccount_ReturnsNoOtherProfileField(t *testing.T) {
	// Every field of the profile gets a value of its own, by reflection, so
	// that a field added to the profile later is covered without a change here.
	metadata := &model.UserMetadata{}
	markers := map[string]string{}
	fields := reflect.ValueOf(metadata).Elem()
	for i := range fields.NumField() {
		name, _, _ := strings.Cut(fields.Type().Field(i).Tag.Get("json"), ",")
		value, ok := fields.Field(i).Addr().Interface().(**string)
		require.True(t, ok, "profile field %q is not a *string: give it a value here", name)
		markers[name] = name + "-profile-marker"
		*value = converters.StringPtr(markers[name])
	}
	for _, name := range []string{
		"picture", "zoneinfo", "name", "given_name", "family_name", "job_title", "organization",
		"organization_domain", "country", "state_province", "city", "address", "postal_code",
		"phone_number", "t_shirt_size", "bio", "skills",
	} {
		require.Contains(t, markers, name)
	}

	user := databaseLoginUser(true)
	user.UserMetadata = metadata
	handler := newAccountHandler(t, WithUserReaderForMessageHandler(accountReader(t, user)))

	reply := readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`)

	data := rawAccountData(t, reply)
	allowed := []string{"username", "name", "organization", "job_title", "country", "blocked", "emails", "logins"}
	for key := range data {
		require.Contains(t, allowed, key)
	}
	returned := map[string]bool{"name": true, "organization": true, "job_title": true, "country": true}
	for name, marker := range markers {
		if returned[name] {
			require.JSONEq(t, `"`+marker+`"`, string(data[name]))
			continue
		}
		require.NotContains(t, reply, marker)
	}
}

// The organization, the job title and the country of the account read are
// those user_metadata.read returns for the same record, without the white
// space around them: user_metadata.read returns a value as it is stored.
func TestGetUserAccount_ProfileFieldsMatchUserMetadataRead(t *testing.T) {
	type profile struct {
		Organization string `json:"organization"`
		JobTitle     string `json:"job_title"`
		Country      string `json:"country"`
	}
	tests := []struct {
		name   string
		stored profile
	}{
		{name: "values as they are", stored: profile{Organization: "Example Corp", JobTitle: "Engineer", Country: "Spain"}},
		{name: "values stored with white space around them", stored: profile{Organization: "  Example Corp ", JobTitle: "\tEngineer", Country: "Spain\n"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &mockUserServiceReader{
				getUserFunc: func(context.Context, *model.User) (*model.User, error) {
					user := databaseLoginUser(false)
					user.UserMetadata.Organization = converters.StringPtr(tt.stored.Organization)
					user.UserMetadata.JobTitle = converters.StringPtr(tt.stored.JobTitle)
					user.UserMetadata.Country = converters.StringPtr(tt.stored.Country)
					return user, nil
				},
			}
			handler := newAccountHandler(t, WithUserReaderForMessageHandler(reader))

			metadataReply, err := handler.GetUserMetadata(context.Background(), &mockTransportMessenger{data: []byte("auth0|jdoe")})
			require.NoError(t, err)
			var userMetadata struct {
				Success bool    `json:"success"`
				Data    profile `json:"data"`
			}
			require.NoError(t, json.Unmarshal(metadataReply, &userMetadata))
			require.True(t, userMetadata.Success, "reply: %s", metadataReply)
			require.Equal(t, tt.stored, userMetadata.Data)

			account := accountData(t, readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`))

			require.Equal(t,
				profile{
					Organization: strings.TrimSpace(userMetadata.Data.Organization),
					JobTitle:     strings.TrimSpace(userMetadata.Data.JobTitle),
					Country:      strings.TrimSpace(userMetadata.Data.Country),
				},
				profile{Organization: account.Organization, JobTitle: account.JobTitle, Country: account.Country},
			)
			require.Equal(t, profile{Organization: "Example Corp", JobTitle: "Engineer", Country: "Spain"},
				profile{Organization: account.Organization, JobTitle: account.JobTitle, Country: account.Country})
		})
	}
}

// mockAccountSearcher is a mock implementation of port.UserAccountSearcher.
type mockAccountSearcher struct {
	matches     []model.UserAccountMatch
	err         error
	validateErr error
	// block makes SearchAccounts wait for its context to end.
	block bool

	calls int
	query string
	limit int
}

func (m *mockAccountSearcher) ValidateAccountQuery(string) error {
	return m.validateErr
}

func (m *mockAccountSearcher) SearchAccounts(ctx context.Context, query string, limit int) ([]model.UserAccountMatch, error) {
	m.calls++
	m.query, m.limit = query, limit
	if m.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return m.matches, m.err
}

func TestSearchUserAccounts(t *testing.T) {
	tooFewCharacters := errors.NewValidation("query needs at least one term of 3 or more characters")

	tests := []struct {
		name        string
		searcher    *mockAccountSearcher
		withoutImpl bool
		payload     string
		wantReply   string
		wantCalls   int
		wantQuery   string
		wantLimit   int
	}{
		{
			name: "returns usernames and names only",
			searcher: &mockAccountSearcher{matches: []model.UserAccountMatch{
				{Username: "jdoe", Name: "Jo Doe"},
				{Username: "jroe", Name: "Jo Roe"},
			}},
			payload:   `{"query":" jo doe "}`,
			wantReply: `{"success":true,"users":[{"username":"jdoe","name":"Jo Doe"},{"username":"jroe","name":"Jo Roe"}]}`,
			wantCalls: 1,
			wantQuery: "jo doe",
		},
		{
			name:      "no match is an empty list, not null",
			searcher:  &mockAccountSearcher{},
			payload:   `{"query":"nobody"}`,
			wantReply: `{"success":true,"users":[]}`,
			wantCalls: 1,
			wantQuery: "nobody",
		},
		{
			name:      "forwards the limit",
			searcher:  &mockAccountSearcher{},
			payload:   `{"query":"jdoe","limit":50}`,
			wantReply: `{"success":true,"users":[]}`,
			wantCalls: 1,
			wantQuery: "jdoe",
			wantLimit: 50,
		},
		{
			name: "a name that holds an address is omitted",
			searcher: &mockAccountSearcher{matches: []model.UserAccountMatch{
				{Username: "jdoe", Name: "jdoe@example.test"},
			}},
			payload:   `{"query":"jdoe"}`,
			wantReply: `{"success":true,"users":[{"username":"jdoe"}]}`,
			wantCalls: 1,
			wantQuery: "jdoe",
		},
		{
			name:      "an email address is searched, and is in no reply",
			searcher:  &mockAccountSearcher{matches: []model.UserAccountMatch{{Username: "jdoe", Name: "Jo Doe"}}},
			payload:   `{"query":"jdoe@example.test"}`,
			wantReply: `{"success":true,"users":[{"username":"jdoe","name":"Jo Doe"}]}`,
			wantCalls: 1,
			wantQuery: "jdoe@example.test",
		},
		{name: "a query the searcher refuses", searcher: &mockAccountSearcher{validateErr: tooFewCharacters}, payload: `{"query":"jo"}`, wantReply: replyInvalidRequest},
		{name: "invalid JSON", searcher: &mockAccountSearcher{}, payload: `{`, wantReply: replyInvalidRequest},
		{name: "invalid UTF-8", searcher: &mockAccountSearcher{}, payload: "{\"query\":\"jo\xffdoe\"}", wantReply: replyInvalidRequest},
		{name: "missing query", searcher: &mockAccountSearcher{}, payload: `{}`, wantReply: replyInvalidRequest},
		{name: "blank query", searcher: &mockAccountSearcher{}, payload: `{"query":"  "}`, wantReply: replyInvalidRequest},
		{name: "query too long", searcher: &mockAccountSearcher{}, payload: `{"query":"` + strings.Repeat("a", 201) + `"}`, wantReply: replyInvalidRequest},
		{
			name:      "searcher failures reply the fixed text",
			searcher:  &mockAccountSearcher{err: errors.NewUnexpected("upstream returned status 429 for jo doe")},
			payload:   `{"query":"jo doe"}`,
			wantReply: replySearchUnavailable,
			wantCalls: 1,
			wantQuery: "jo doe",
		},
		{
			name:        "unavailable when no searcher is wired",
			searcher:    &mockAccountSearcher{},
			withoutImpl: true,
			payload:     `{"query":"jo doe"}`,
			wantReply:   replySearchUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts []MessageHandlerOrchestratorOption
			if !tt.withoutImpl {
				opts = append(opts, WithUserAccountSearcherForMessageHandler(tt.searcher))
			}
			handler := newAccountHandler(t, opts...)

			require.Equal(t, tt.wantReply, searchUserAccounts(t, handler, tt.payload))
			require.Equal(t, tt.wantCalls, tt.searcher.calls)
			require.Equal(t, tt.wantQuery, tt.searcher.query)
			require.Equal(t, tt.wantLimit, tt.searcher.limit)
		})
	}
}

// The account read and the account search take from one token bucket.
func TestUserAccountLookup_SharesOneTokenBucket(t *testing.T) {
	reads := 0
	reader := accountReader(t, nil)
	reader.getUserFunc = func(context.Context, *model.User) (*model.User, error) {
		reads++
		return &model.User{UserID: "auth0|jdoe"}, nil
	}
	searcher := &mockAccountSearcher{}
	handler := newAccountHandler(t,
		WithUserReaderForMessageHandler(reader),
		WithUserAccountSearcherForMessageHandler(searcher),
	)

	// The clock stands still, and a wait is recorded instead of slept, as if
	// the waiting requests were all in flight at one instant.
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var waits []time.Duration
	handler.userAccountLimiter.now = func() time.Time { return clock }
	handler.userAccountLimiter.sleep = func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		return true
	}

	read := func() string { return readUserAccount(t, handler, `{"user_id":"auth0|jdoe"}`) }
	search := func() string { return searchUserAccounts(t, handler, `{"query":"jo doe"}`) }

	// Five requests pass at once, on either subject.
	for _, reply := range []string{read(), search(), read(), search(), read()} {
		require.Contains(t, reply, `"success":true`)
	}
	require.Empty(t, waits)

	// The next two wait for the tokens of the next two seconds.
	require.Contains(t, search(), `"success":true`)
	require.Contains(t, read(), `"success":true`)
	require.Equal(t, []time.Duration{time.Second, 2 * time.Second}, waits)
	require.Equal(t, 7, reads+searcher.calls)

	// A request whose token cannot arrive within 2 s is refused at once and
	// calls no provider.
	require.Equal(t, replyReadUnavailable, read())
	require.Equal(t, replySearchUnavailable, search())

	// An invalid request takes no token and waits for none.
	require.Equal(t, replyInvalidRequest, readUserAccount(t, handler, `{}`))
	require.Equal(t, replyInvalidRequest, searchUserAccounts(t, handler, `{"query":"  "}`))
	searcher.validateErr = errors.NewValidation("query needs at least one term of 3 or more characters")
	require.Equal(t, replyInvalidRequest, search())
	searcher.validateErr = nil

	require.Len(t, waits, 2)
	require.Equal(t, 7, reads+searcher.calls)

	// Neither the refused nor the invalid requests took a token: a second
	// later, the next request waits the same two seconds.
	clock = clock.Add(time.Second)
	require.Contains(t, read(), `"success":true`)
	require.Equal(t, 2*time.Second, waits[2])

	// After a quiet spell the bucket holds the burst again, and no more.
	clock = clock.Add(time.Hour)
	waits = nil
	for range userAccountRateBurst {
		require.Contains(t, read(), `"success":true`)
	}
	require.Empty(t, waits)
	require.Contains(t, read(), `"success":true`)
	require.Equal(t, []time.Duration{time.Second}, waits)
}
