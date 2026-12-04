// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"golang.org/x/oauth2"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

// accountMessage is a request on the account read subject.
type accountMessage struct{ data string }

func (m accountMessage) Subject() string      { return constants.UserAccountReadSubject }
func (m accountMessage) Data() []byte         { return []byte(m.data) }
func (m accountMessage) Respond([]byte) error { return nil }

// scriptedAPI answers each Management API request with the next entry of the
// script of its path, repeating the last one, and counts the requests.
type scriptedAPI struct {
	mu       sync.Mutex
	scripts  map[string][]scriptedAnswer
	requests []string
}

type scriptedAnswer struct {
	status int
	body   string
	// location, when set, is the Location header of a redirect.
	location string
}

func (s *scriptedAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, req.URL.Path)

	answer := scriptedAnswer{status: http.StatusNotFound, body: `{"message":"The user does not exist."}`}
	if script := s.scripts[req.URL.Path]; len(script) > 0 {
		answer = script[0]
		if len(script) > 1 {
			s.scripts[req.URL.Path] = script[1:]
		}
	}
	header := http.Header{"Content-Type": {"application/json"}}
	if answer.location != "" {
		header.Set("Location", answer.location)
	}
	return &http.Response{
		StatusCode: answer.status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(answer.body)),
		Request:    req,
	}, nil
}

// The account read promises at most three Management API calls a request: a
// search for a username, the read of the record, and the read of its sign-in
// blocks. Its reader sends each of them once, whatever Auth0 answers, a
// redirect included, and asks for the blocks only of an account it has read.
func TestUserAccountReader_NeverRetries(t *testing.T) {
	const (
		searchPath  = "/api/v2/users"
		readPath    = "/api/v2/users/auth0|jdoe"
		blocksPath  = "/api/v2/user-blocks/auth0|jdoe"
		record      = `{"user_id":"auth0|jdoe","identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"jdoe"}]}`
		found       = `{"success":true,"data":{"username":"jdoe","blocked":false,"sign_in_blocked":false,"emails":[],"logins":[]}}`
		foundOnly   = `{"success":true,"data":{"username":"jdoe","blocked":false,"emails":[],"logins":[]}}`
		unavailable = `{"success":false,"error":"user account read is unavailable"}`
	)
	ok := scriptedAnswer{status: http.StatusOK, body: record}
	okList := scriptedAnswer{status: http.StatusOK, body: "[" + record + "]"}
	none := scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":[]}`}
	// A redirect to a path that would answer, and one to the path itself.
	const elsewhere = "/api/v2/elsewhere"
	redirected := scriptedAnswer{status: http.StatusFound, location: elsewhere}
	throttled := scriptedAnswer{status: http.StatusTooManyRequests, body: `{"message":"Too Many Requests"}`}
	failing := scriptedAnswer{status: http.StatusServiceUnavailable, body: `{"message":"unavailable"}`}

	tests := []struct {
		name         string
		body         string
		scripts      map[string][]scriptedAnswer
		wantReply    string
		wantRequests []string
	}{
		{
			name:         "by user id",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {ok}, blocksPath: {none}},
			wantReply:    found,
			wantRequests: []string{readPath, blocksPath},
		},
		{
			name:         "by username",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {okList}, readPath: {ok}, blocksPath: {none}},
			wantReply:    found,
			wantRequests: []string{searchPath, readPath, blocksPath},
		},
		{
			name:         "the read is throttled",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {throttled}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{readPath},
		},
		{
			name:         "the read fails once and would then succeed",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {failing, ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{readPath},
		},
		{
			name:         "the search fails",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {failing}, readPath: {ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{searchPath},
		},
		{
			name:         "the search is throttled once and would then succeed",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {throttled, okList}, readPath: {ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{searchPath},
		},
		{
			name:         "the search succeeds and the read is throttled",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {okList}, readPath: {throttled, ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{searchPath, readPath},
		},
		{
			name:         "the search finds no account",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {{status: http.StatusOK, body: `[]`}}, readPath: {ok}, blocksPath: {none}},
			wantReply:    `{"success":false,"error":"user not found"}`,
			wantRequests: []string{searchPath},
		},
		{
			name:         "an unknown user id",
			body:         `{"user_id":"auth0|nobody"}`,
			scripts:      map[string][]scriptedAnswer{"/api/v2/user-blocks/auth0|nobody": {none}},
			wantReply:    `{"success":false,"error":"user not found"}`,
			wantRequests: []string{"/api/v2/users/auth0|nobody"},
		},
		{
			name:         "the blocks request fails once and would then succeed",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {ok}, blocksPath: {failing, none}},
			wantReply:    foundOnly,
			wantRequests: []string{readPath, blocksPath},
		},
		{
			name:         "the blocks request is throttled once and would then succeed",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {okList}, readPath: {ok}, blocksPath: {throttled, none}},
			wantReply:    foundOnly,
			wantRequests: []string{searchPath, readPath, blocksPath},
		},
		{
			name:         "the blocks request is redirected",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {ok}, blocksPath: {redirected}, elsewhere: {none}},
			wantReply:    foundOnly,
			wantRequests: []string{readPath, blocksPath},
		},
		{
			name: "the blocks request is redirected to itself",
			body: `{"username":"jdoe"}`,
			scripts: map[string][]scriptedAnswer{searchPath: {okList}, readPath: {ok},
				blocksPath: {{status: http.StatusTemporaryRedirect, location: blocksPath}}},
			wantReply:    foundOnly,
			wantRequests: []string{searchPath, readPath, blocksPath},
		},
		{
			name:         "the read is redirected",
			body:         `{"user_id":"auth0|jdoe"}`,
			scripts:      map[string][]scriptedAnswer{readPath: {redirected}, elsewhere: {ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{readPath},
		},
		{
			name:         "the search is redirected",
			body:         `{"username":"jdoe"}`,
			scripts:      map[string][]scriptedAnswer{searchPath: {redirected}, elsewhere: {okList}, readPath: {ok}, blocksPath: {none}},
			wantReply:    unavailable,
			wantRequests: []string{searchPath},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &scriptedAPI{scripts: tt.scripts}
			reader := newUserAccountReader("test-tenant.auth0.com", searchTokenSource{token: "m2m-token"}, api)
			handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountReaderForMessageHandler(reader))

			reply, err := handler.GetUserAccount(context.Background(), accountMessage{data: tt.body})

			require.NoError(t, err)
			assert.JSONEq(t, tt.wantReply, string(reply))
			assert.Equal(t, tt.wantRequests, api.requests)
		})
	}
}

// The account read accepts any username, so its reader sends the username as
// a quoted exact value, and takes the account whose database identity has it.
func TestUserAccountReader_UsernameSearch(t *testing.T) {
	lfid := func(userID, username string) string {
		id, err := json.Marshal(username)
		require.NoError(t, err)
		return `{"user_id":"` + userID + `","identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":` + string(id) + `}]}`
	}

	queries := map[string]string{
		"a+b":     `identities.user_id:"a+b"`,
		"a-b":     `identities.user_id:"a-b"`,
		"o'neil":  `identities.user_id:"o'neil"`,
		"-alice":  `identities.user_id:"-alice"`,
		"+x":      `identities.user_id:"+x"`,
		"AND":     `identities.user_id:"AND"`,
		"jo doe":  `identities.user_id:"jo doe"`,
		`jo"doe`:  `identities.user_id:"jo\"doe"`,
		`jo\doe`:  `identities.user_id:"jo\\doe"`,
		"a:b*(c)": `identities.user_id:"a:b*(c)"`,
	}
	for username, wantQuery := range queries {
		t.Run(username, func(t *testing.T) {
			api := &fakeManagementAPI{body: "[" + lfid("auth0|x", username) + "]"}
			reader := newUserAccountReader(testImpersonationDomain, searchTokenSource{token: "m2m-token"}, api)

			user, err := reader.SearchUser(context.Background(), &model.User{Username: username}, constants.CriteriaTypeUsername)

			require.NoError(t, err)
			assert.Equal(t, "auth0|x", user.UserID)
			require.Len(t, api.requests, 1)
			assert.Equal(t, "/api/v2/users", api.requests[0].URL.Path)
			assert.Equal(t, wantQuery, api.requests[0].URL.Query().Get("q"))
			assert.Equal(t, "v3", api.requests[0].URL.Query().Get("search_engine"))
		})
	}

	// Auth0 matches identities.user_id on every identity of every account.
	results := map[string]struct {
		body string
		want string
	}{
		"another account's login has that ID": {
			body: `[{"user_id":"github|12345","identities":[{"connection":"github","provider":"github","user_id":12345},` +
				`{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"alex"}]},` + lfid("auth0|wanted", "12345") + `]`,
			want: "auth0|wanted",
		},
		"only another account's login has that ID": {
			body: `[{"user_id":"github|12345","identities":[{"connection":"github","provider":"github","user_id":"12345"}]}]`,
		},
		"an ID that only resembles it": {body: "[" + lfid("auth0|other", "12345 ") + "," + lfid("auth0|upper", "ABC") + "]"},
		"no account at all":            {body: `[]`},
	}
	for name, tt := range results {
		t.Run(name, func(t *testing.T) {
			api := &fakeManagementAPI{body: tt.body}
			reader := newUserAccountReader(testImpersonationDomain, searchTokenSource{token: "m2m-token"}, api)

			user, err := reader.SearchUser(context.Background(), &model.User{Username: "12345"}, constants.CriteriaTypeUsername)

			if tt.want == "" {
				var notFound errors.NotFound
				require.ErrorAs(t, err, &notFound)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, user.UserID)
		})
	}
}

// The organization, the job title and the country come from the record the
// account read already fetches: of an Auth0 record whose profile holds every
// field, the reply carries those three and the name, and the read makes no
// request for them: only the search, the read and the read of the sign-in
// blocks, which every account read makes.
func TestUserAccountReader_ProfileFields(t *testing.T) {
	const (
		searchPath = "/api/v2/users"
		readPath   = "/api/v2/users/auth0|jdoe"
		blocksPath = "/api/v2/user-blocks/auth0|jdoe"
		record     = `{"user_id":"auth0|jdoe","name":"root-name-marker","email":"jdoe@example.test","email_verified":true,` +
			`"identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"jdoe"}],` +
			`"user_metadata":{"name":"Jo Doe","given_name":"given-marker","family_name":"family-marker",` +
			`"picture":"https://example.test/picture-marker","zoneinfo":"zone-marker",` +
			`"job_title":"Engineer","organization":"Example Corp","organization_domain":"domain-marker.example.test",` +
			`"country":"Spain","state_province":"state-marker","city":"city-marker","address":"address-marker",` +
			`"postal_code":"postal-marker","phone_number":"phone-marker","t_shirt_size":"shirt-marker",` +
			`"bio":"bio-marker","skills":"skills-marker"}}`
		want = `{"success":true,"data":{"username":"jdoe","name":"Jo Doe",` +
			`"organization":"Example Corp","job_title":"Engineer","country":"Spain","blocked":false,"sign_in_blocked":false,` +
			`"emails":[{"email":"jdoe@example.test","primary":true,"verified":true}],"logins":[]}}`
	)

	// What user_metadata.read sends as data for this record: the profile as
	// the adapter maps it.
	var auth0User Auth0User
	require.NoError(t, json.Unmarshal([]byte(record), &auth0User))
	metadataJSON, err := json.Marshal(auth0User.ToUser().UserMetadata)
	require.NoError(t, err)
	var metadata map[string]string
	require.NoError(t, json.Unmarshal(metadataJSON, &metadata))
	require.Len(t, metadata, 17, "the fixture must set every field of the profile")

	tests := []struct {
		body         string
		wantRequests []string
	}{
		{body: `{"user_id":"auth0|jdoe"}`, wantRequests: []string{readPath, blocksPath}},
		{body: `{"username":"jdoe"}`, wantRequests: []string{searchPath, readPath, blocksPath}},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			api := &scriptedAPI{scripts: map[string][]scriptedAnswer{
				searchPath: {{status: http.StatusOK, body: "[" + record + "]"}},
				readPath:   {{status: http.StatusOK, body: record}},
				blocksPath: {{status: http.StatusOK, body: `{"blocked_for":[]}`}},
			}}
			reader := newUserAccountReader("test-tenant.auth0.com", searchTokenSource{token: "m2m-token"}, api)
			handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountReaderForMessageHandler(reader))

			reply, err := handler.GetUserAccount(context.Background(), accountMessage{data: tt.body})

			require.NoError(t, err)
			assert.JSONEq(t, want, string(reply))
			assert.NotContains(t, string(reply), "-marker")
			assert.Equal(t, tt.wantRequests, api.requests)

			var account struct {
				Data map[string]json.RawMessage `json:"data"`
			}
			require.NoError(t, json.Unmarshal(reply, &account))
			for _, key := range []string{"organization", "job_title", "country"} {
				assert.JSONEq(t, `"`+metadata[key]+`"`, string(account.Data[key]), key)
			}
		})
	}
}

// stalledTokenSource is a token endpoint that does not answer until released,
// and then fails. It counts the fetches it was asked for.
type stalledTokenSource struct {
	release chan struct{}
	fetches *atomic.Int32
}

func (s stalledTokenSource) Token() (*oauth2.Token, error) {
	s.fetches.Add(1)
	<-s.release
	return nil, stderrors.New("released")
}

// A token fetch takes no context and can last 30 seconds. The account lookup
// waits for it only as long as its request lasts, with a cold token cache and
// with an expired one, and sends nothing to the Management API. The requests
// that give up share the one fetch and queue none of their own.
func TestUserAccountLookup_StalledTokenFetch(t *testing.T) {
	caches := map[string]*oauth2.Token{
		"cold cache":    nil,
		"expired token": {AccessToken: "old", Expiry: time.Now().Add(-time.Hour)},
	}

	for name, cached := range caches {
		t.Run(name, func(t *testing.T) {
			stalled := stalledTokenSource{release: make(chan struct{}), fetches: &atomic.Int32{}}
			tokens := &requestBoundTokens{source: &TokenManager{tokenSource: oauth2.ReuseTokenSource(cached, stalled)}}

			api := &fakeManagementAPI{body: `[]`}
			handler := service.NewMessageHandlerOrchestrator(
				service.WithUserAccountReaderForMessageHandler(newUserAccountReader(testImpersonationDomain, tokens, api)),
				service.WithUserAccountSearcherForMessageHandler(&userAccountSearch{search: &userSearch{
					domain:     testImpersonationDomain,
					tokens:     tokens,
					httpClient: newUserSearchHTTPClient(api),
				}}),
			)
			read := func() string {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				reply, err := handler.GetUserAccount(ctx, accountMessage{data: `{"username":"jdoe"}`})
				require.NoError(t, err)
				return string(reply)
			}
			search := func() string {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				reply, err := handler.SearchUserAccounts(ctx, searchMessage{data: `{"query":"jdoe"}`})
				require.NoError(t, err)
				return string(reply)
			}

			start := time.Now()
			for range 2 {
				assert.Equal(t, `{"success":false,"error":"user account read is unavailable"}`, read())
				assert.Equal(t, `{"success":false,"error":"user account search is unavailable"}`, search())
			}
			assert.Less(t, time.Since(start), 5*time.Second)
			assert.Zero(t, api.count())
			assert.Equal(t, int32(1), stalled.fetches.Load(), "the requests must share one fetch")

			// The fetch fails. No request that gave up starts another.
			close(stalled.release)
			require.Eventually(t, func() bool {
				tokens.mu.Lock()
				defer tokens.mu.Unlock()
				return tokens.pending == nil
			}, 5*time.Second, time.Millisecond)
			assert.Equal(t, int32(1), stalled.fetches.Load())

			// A request that has already ended starts none either.
			ended, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := tokens.GetToken(ended)
			require.ErrorIs(t, err, context.Canceled)
			assert.Equal(t, int32(1), stalled.fetches.Load())

			// The next request fetches again, for itself.
			assert.Equal(t, `{"success":false,"error":"user account read is unavailable"}`, read())
			require.Eventually(t, func() bool { return stalled.fetches.Load() == 2 }, 5*time.Second, time.Millisecond)
		})
	}
}

// On the Auth0 path, with logging at debug, no log line holds the username,
// the user ID, a handle, an email, the organization, the job title or the
// country of an account that is read, found or not, nor the identifier or the
// IP address of a block of sign-in, read or not, and no request to Auth0
// records a span: its URL holds the identifier.
func TestUserAccountReader_LogsNoIdentifier(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	record := `{"user_id":"auth0|id.unique-marker","email":"mail-marker@example.test","identities":[` +
		`{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"jdoe unique-marker"},` +
		`{"connection":"github","provider":"github","user_id":4242,"profileData":{"nickname":"handle-marker"}}],` +
		`"user_metadata":{"organization":"organization-marker","job_title":"title-marker","country":"country-marker"}}`
	second := `{"user_id":"auth0|second.unique-marker","identities":[` +
		`{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"second unique-marker"}]}`
	api := &scriptedAPI{scripts: map[string][]scriptedAnswer{
		"/api/v2/users":                        {{status: http.StatusOK, body: "[" + record + "]"}, {status: http.StatusOK, body: "[]"}},
		"/api/v2/users/auth0|id.unique-marker": {{status: http.StatusOK, body: record}, {status: http.StatusOK, body: record}, {status: http.StatusTooManyRequests, body: `{"message":"Too Many Requests for auth0|id.unique-marker"}`}},
		"/api/v2/user-blocks/auth0|id.unique-marker": {{status: http.StatusOK, body: `{"blocked_for":[` +
			`{"identifier":"block-marker","ip":"192.0.2.10"},{"identifier":"block-marker@example.test","ip":"2001:db8::7"}]}`}},
		"/api/v2/users/auth0|second.unique-marker": {{status: http.StatusOK, body: second}},
		"/api/v2/user-blocks/auth0|second.unique-marker": {
			{status: http.StatusInternalServerError, body: `{"message":"no blocks for block-marker at 192.0.2.10"}`},
		},
	}}
	reader := newUserAccountReader("test-tenant.auth0.com", searchTokenSource{token: "m2m-token"}, api,
		otelhttp.WithTracerProvider(provider))
	handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountReaderForMessageHandler(reader))

	for _, tt := range []struct{ body, want string }{
		{`{"username":"jdoe unique-marker"}`, `"handle":"handle-marker"`},
		{`{"user_id":"auth0|id.unique-marker"}`, `"organization":"organization-marker","job_title":"title-marker","country":"country-marker"`},
		{`{"username":"jdoe unique-marker"}`, `"error":"user not found"`},
		{`{"user_id":"auth0|id.unique-marker"}`, `"error":"user account read is unavailable"`},
		{`{"user_id":"auth0|missing.unique-marker"}`, `"error":"user not found"`},
		// The blocks request fails, with an answer that names a block.
		{`{"user_id":"auth0|second.unique-marker"}`, `"username":"second unique-marker"`},
	} {
		reply, err := handler.GetUserAccount(context.Background(), accountMessage{data: tt.body})
		require.NoError(t, err)
		require.Contains(t, string(reply), tt.want)
		for _, absent := range []string{"block-marker", "192.0.2.10", "2001:db8"} {
			assert.NotContains(t, string(reply), absent)
		}
	}

	got := logs.String()
	for _, absent := range []string{"unique-marker", "handle-marker", "mail-marker", "organization-marker", "title-marker", "country-marker", "block-marker", "192.0.2.10", "2001:db8"} {
		assert.NotContains(t, got, absent)
	}
	assert.Contains(t, got, `"outcome":"found"`)
	assert.Contains(t, got, `"level":"WARN","msg":"user account sign-in block is not known","error":"failed to read sign-in blocks: status code: 500"`)

	assert.Len(t, api.requests, 10, "the fixture must reach Auth0 for the test to mean anything")
	assert.Empty(t, recorder.Ended())
}

// stallingBlocks answers as the API under it does, except that a request for
// sign-in blocks gets no answer: it ends when its context does.
type stallingBlocks struct{ api *scriptedAPI }

func (s stallingBlocks) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(req.URL.Path, "/api/v2/user-blocks/") {
		return s.api.RoundTrip(req)
	}
	s.api.mu.Lock()
	s.api.requests = append(s.api.requests, req.URL.Path)
	s.api.mu.Unlock()

	<-req.Context().Done()
	return nil, req.Context().Err()
}

// The account read says whether Auth0 holds a block of sign-in for the
// account, and nothing of the block itself. When Auth0 does not say, the read
// still returns the whole account, without the field, and logs one warning.
func TestUserAccountReader_SignInBlocked(t *testing.T) {
	const (
		searchPath = "/api/v2/users"
		readPath   = "/api/v2/users/auth0|jdoe"
		blocksPath = "/api/v2/user-blocks/auth0|jdoe"
		record     = `{"user_id":"auth0|jdoe","email":"jdoe@example.test","email_verified":true,"user_metadata":{"name":"Jo Doe"},` +
			`"identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"jdoe"},` +
			`{"connection":"github","provider":"github","user_id":4242,"profileData":{"nickname":"jdoe-gh"}}]}`
		// The account as the reply holds it, around the field under test.
		replyStart = `{"success":true,"data":{"username":"jdoe","name":"Jo Doe","blocked":false,`
		replyEnd   = `"emails":[{"email":"jdoe@example.test","primary":true,"verified":true}],"logins":[{"provider":"github","handle":"jdoe-gh"}]}}`
	)
	// What a block holds, and the reply and the logs must not.
	ofABlock := []string{"jdoe.blocked", "192.0.2.10", "198.51.100.7", "2001:db8"}

	tests := []struct {
		name string
		// blocks is Auth0's answer to the blocks request; stalled means none.
		blocks  scriptedAnswer
		stalled bool
		// byUsername reads the account by username: the blocks request is then
		// the third to Auth0, after the search and the read.
		byUsername bool
		// want is the field as the reply holds it; empty when it must be absent.
		want string
		// wantWarning is the error of the one warning, when the field is absent.
		wantWarning string
	}{
		{
			name:   "one block",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":[{"identifier":"jdoe.blocked","ip":"192.0.2.10"}]}`},
			want:   `"sign_in_blocked":true,`,
		},
		{
			name: "three blocks",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":[{"identifier":"jdoe.blocked","ip":"192.0.2.10"},` +
				`{"identifier":"jdoe.blocked@example.test","ip":"198.51.100.7"},` +
				`{"identifier":"jdoe.blocked","ip":"2001:db8::7","connection":"Username-Password-Authentication"}]}`},
			want: `"sign_in_blocked":true,`,
		},
		{
			name:   "a block with no IP address",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":[{"identifier":"jdoe.blocked"}]}`},
			want:   `"sign_in_blocked":true,`,
		},
		{
			name:   "an empty list",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":[]}`},
			want:   `"sign_in_blocked":false,`,
		},
		{
			name:   "no list",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{}`},
			want:   `"sign_in_blocked":false,`,
		},
		{
			name:   "a null list",
			blocks: scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":null}`},
			want:   `"sign_in_blocked":false,`,
		},
		{
			name:        "a server error",
			blocks:      scriptedAnswer{status: http.StatusInternalServerError, body: `{"message":"no blocks for jdoe.blocked at 192.0.2.10"}`},
			wantWarning: "failed to read sign-in blocks: status code: 500",
		},
		{
			name:        "throttled",
			blocks:      scriptedAnswer{status: http.StatusTooManyRequests, body: `{"message":"Too Many Requests"}`},
			wantWarning: "failed to read sign-in blocks: status code: 429",
		},
		{
			name:        "refused",
			blocks:      scriptedAnswer{status: http.StatusForbidden, body: `{"message":"Insufficient scope"}`},
			wantWarning: "failed to read sign-in blocks: status code: 403",
		},
		{
			name:        "no such user",
			blocks:      scriptedAnswer{status: http.StatusNotFound, body: `{"message":"User not found."}`},
			wantWarning: "failed to read sign-in blocks: status code: 404",
		},
		{
			name:        "a body that is not JSON",
			blocks:      scriptedAnswer{status: http.StatusOK, body: `<html>jdoe.blocked 192.0.2.10</html>`},
			wantWarning: "failed to read sign-in blocks: no usable answer",
		},
		{
			name:        "a list that is not one",
			blocks:      scriptedAnswer{status: http.StatusOK, body: `{"blocked_for":"jdoe.blocked 192.0.2.10"}`},
			wantWarning: "failed to read sign-in blocks: no usable answer",
		},
		{
			name:        "an empty body",
			blocks:      scriptedAnswer{status: http.StatusOK, body: ``},
			wantWarning: "failed to read sign-in blocks: no usable answer",
		},
		{
			name:        "a null body",
			blocks:      scriptedAnswer{status: http.StatusOK, body: `null`},
			wantWarning: "failed to read sign-in blocks: no usable answer",
		},
		{
			name:        "a redirect",
			blocks:      scriptedAnswer{status: http.StatusFound, location: "/api/v2/elsewhere", body: `jdoe.blocked 192.0.2.10`},
			wantWarning: "failed to read sign-in blocks: status code: 302",
		},
		{
			name:        "no answer in time",
			stalled:     true,
			wantWarning: "failed to read sign-in blocks: context deadline exceeded",
		},
		{
			name:        "no answer in time, as the third request",
			stalled:     true,
			byUsername:  true,
			wantWarning: "failed to read sign-in blocks: context deadline exceeded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			api := &scriptedAPI{scripts: map[string][]scriptedAnswer{
				searchPath: {{status: http.StatusOK, body: "[" + record + "]"}},
				readPath:   {{status: http.StatusOK, body: record}},
				blocksPath: {tt.blocks},
				// Where a redirect points: it would answer "no block".
				"/api/v2/elsewhere": {{status: http.StatusOK, body: `{"blocked_for":[]}`}},
			}}
			body, by, wantRequests := `{"user_id":"auth0|jdoe"}`, "user_id", []string{readPath, blocksPath}
			if tt.byUsername {
				body, by, wantRequests = `{"username":"jdoe"}`, "username", []string{searchPath, readPath, blocksPath}
			}
			var transport http.RoundTripper = api
			timeout := time.Minute
			if tt.stalled {
				transport = stallingBlocks{api: api}
				timeout = 100 * time.Millisecond
			}
			reader := newUserAccountReader("test-tenant.auth0.com", searchTokenSource{token: "m2m-token"}, transport)
			handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountReaderForMessageHandler(reader))

			// The handler's own deadline is 10 seconds; the caller's shorter one
			// stands in for it.
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			start := time.Now()
			reply, err := handler.GetUserAccount(ctx, accountMessage{data: body})

			require.NoError(t, err)
			assert.Less(t, time.Since(start), 5*time.Second)
			assert.JSONEq(t, replyStart+tt.want+replyEnd, string(reply))
			assert.Equal(t, tt.want == "", !strings.Contains(string(reply), "sign_in_blocked"))
			assert.Equal(t, wantRequests, api.requests, "each request is sent once")

			got := logs.String()
			for _, absent := range ofABlock {
				assert.NotContains(t, string(reply), absent)
				assert.NotContains(t, got, absent)
			}
			// Nor the account's own identifier, which the URL of the request holds.
			assert.NotContains(t, got, "jdoe")

			if tt.wantWarning == "" {
				assert.Zero(t, strings.Count(got, `"level":"WARN"`))
				return
			}
			assert.Equal(t, 1, strings.Count(got, `"level":"WARN"`))
			assert.Contains(t, got, `"level":"WARN","msg":"user account sign-in block is not known","error":"`+tt.wantWarning+`"}`)
			assert.Contains(t, got, `"msg":"user account read","by":"`+by+`","outcome":"found"`)
		})
	}
}

// The blocks request names the account by its user ID, asks for the blocks
// Auth0 enforces now, and carries the token of the account lookup.
func TestUserAccountReader_SignInBlocked_Request(t *testing.T) {
	api := &fakeManagementAPI{body: `{"blocked_for":[{"identifier":"jdoe.blocked","ip":"192.0.2.10"}]}`}
	reader := newUserAccountReader(testImpersonationDomain, searchTokenSource{token: "m2m-token"}, api)

	blocked, err := reader.SignInBlocked(context.Background(), &model.User{UserID: "auth0|jo/doe"})

	require.NoError(t, err)
	assert.True(t, blocked)
	require.Len(t, api.requests, 1)
	request := api.requests[0]
	assert.Equal(t, http.MethodGet, request.Method)
	assert.Equal(t, testImpersonationDomain, request.URL.Host)
	// The ID is one path segment, whatever it holds.
	assert.Equal(t, "/api/v2/user-blocks/auth0%7Cjo%2Fdoe", request.URL.EscapedPath())
	assert.Equal(t, "consider_brute_force_enablement=true", request.URL.RawQuery)
	assert.Equal(t, "Bearer m2m-token", request.Header.Get("Authorization"))

	t.Run("no user ID", func(t *testing.T) {
		api := &fakeManagementAPI{body: `{"blocked_for":[]}`}
		reader := newUserAccountReader(testImpersonationDomain, searchTokenSource{token: "m2m-token"}, api)

		_, err := reader.SignInBlocked(context.Background(), &model.User{Username: "jdoe"})

		var validation errors.Validation
		require.ErrorAs(t, err, &validation)
		assert.Zero(t, api.count())
	})

	t.Run("no token", func(t *testing.T) {
		api := &fakeManagementAPI{body: `{"blocked_for":[]}`}
		reader := newUserAccountReader(testImpersonationDomain, searchTokenSource{err: stderrors.New("token endpoint down")}, api)

		_, err := reader.SignInBlocked(context.Background(), &model.User{UserID: "auth0|jdoe"})

		require.Error(t, err)
		assert.Zero(t, api.count())
	})
}
