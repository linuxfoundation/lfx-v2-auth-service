// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"bytes"
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

const lfidClause = ` AND identities.connection:"Username-Password-Authentication"`

// recordingAuthorizer is a subjectAuthorizer that counts its calls.
type recordingAuthorizer struct {
	calls int
	err   error
}

func (r *recordingAuthorizer) authorizeSubject(context.Context, string) (string, error) {
	r.calls++
	return "auth0|admin", r.err
}

// newTestAccountSearch builds the account search and, over the same client,
// the user search of impersonators with the given authorizer.
func newTestAccountSearch(api http.RoundTripper, authorizer *recordingAuthorizer) (*userAccountSearch, *userSearch) {
	search := &userSearch{
		domain:     testImpersonationDomain,
		authorizer: authorizer,
		tokens:     searchTokenSource{token: "m2m-token"},
		httpClient: newUserSearchHTTPClient(api),
	}
	return &userAccountSearch{search: search}, search
}

// sentQueries returns the q parameter of every request, in order.
func (f *fakeManagementAPI) sentQueries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	queries := make([]string, len(f.requests))
	for i, req := range f.requests {
		queries[i] = req.URL.Query().Get("q")
	}
	return queries
}

func usernames(matches []model.UserAccountMatch) string {
	names := make([]string, len(matches))
	for i, match := range matches {
		names[i] = match.Username
	}
	return strings.Join(names, ",")
}

// The account search sends its own query, which names no email, and
// user.search still sends the query it always sent.
func TestSearchAccounts_Queries(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  []string
		// emailTerm says the query holds an email term, so it names an email.
		emailTerm bool
	}{
		{
			// A partial address matches the root email only, and an email
			// term has no exact username lookup.
			name:      "a partial email address",
			query:     "JDoe@Exa",
			want:      []string{`email:jdoe@exa*` + lfidClause},
			emailTerm: true,
		},
		{
			// A complete address also matches the profile email of any linked
			// identity exactly, in the casings a provider commonly stores.
			name:  "a complete email address",
			query: "J.Doe+x@Example.Test",
			want: []string{
				`(email:j.doe\+x@example.test*` +
					` OR identities.profileData.email:"j.doe+x@example.test"` +
					` OR identities.profileData.email:"J.DOE+X@EXAMPLE.TEST"` +
					` OR identities.profileData.email:"j.doe+x@Example.test"` +
					` OR identities.profileData.email:"J.doe+x@example.test"` +
					` OR identities.profileData.email:"J.doe+x@Example.test"` +
					` OR identities.profileData.email:"J.Doe+x@example.test"` +
					` OR identities.profileData.email:"J.Doe+x@Example.test")` + lfidClause,
			},
			emailTerm: true,
		},
		{
			// An email term keeps every character of its address: "%" is
			// legal there, and splitting on it would search b@exa instead.
			name:      "an address with a character a name cannot hold",
			query:     "A%B@Exa",
			want:      []string{`email:a%b@exa*` + lfidClause},
			emailTerm: true,
		},
		{
			// The marks around a pasted address are no part of it.
			name:  "a name and an address in angle brackets",
			query: "Joan <jdoe@exa>;",
			want: []string{
				`(name:joan* OR given_name:joan* OR family_name:joan* OR username:joan*)` +
					` AND email:jdoe@exa*` + lfidClause,
			},
			emailTerm: true,
		},
		{
			name:  "a name and an email address",
			query: "joan jdoe@exa",
			want: []string{
				`(name:joan* OR given_name:joan* OR family_name:joan* OR username:joan*)` +
					` AND email:jdoe@exa*` + lfidClause,
			},
			emailTerm: true,
		},
		{
			// "jo" is too short to be a term, and a one-term query also looks
			// the exact username up.
			name:  "jo doe",
			query: "jo doe",
			want: []string{
				`(name:doe* OR given_name:doe* OR family_name:doe* OR username:doe*)` + lfidClause,
				`(username:doe OR identities.user_id:"doe")` + lfidClause,
			},
		},
		{
			name:  "jdoe",
			query: "jdoe",
			want: []string{
				`(name:jdoe* OR given_name:jdoe* OR family_name:jdoe* OR username:jdoe*)` + lfidClause,
				`(username:jdoe OR identities.user_id:"jdoe")` + lfidClause,
			},
		},
		{
			// What a name holds stays in a term; the signs of an email address
			// separate terms, as any other character does.
			name:  "term characters",
			query: "O'Neil_Smith-Jones+j.doe",
			want: []string{
				`(name:o'neil* OR given_name:o'neil* OR family_name:o'neil* OR username:o'neil*)` +
					` AND (name:smith\-jones* OR given_name:smith\-jones* OR family_name:smith\-jones* OR username:smith\-jones*)` +
					` AND (name:j.doe* OR given_name:j.doe* OR family_name:j.doe* OR username:j.doe*)` + lfidClause,
			},
		},
		{
			name:  "terms are AND-ed",
			query: "Joan Doe",
			want: []string{
				`(name:joan* OR given_name:joan* OR family_name:joan* OR username:joan*)` +
					` AND (name:doe* OR given_name:doe* OR family_name:doe* OR username:doe*)` + lfidClause,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeManagementAPI{body: `[]`}
			accounts, _ := newTestAccountSearch(api, &recordingAuthorizer{})

			if _, err := accounts.SearchAccounts(context.Background(), tt.query, 10); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got := api.sentQueries(); strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
			for _, req := range api.requests {
				// No search asks for an email field: nothing of an email is read back.
				if fields := req.URL.Query().Get("fields"); fields != "user_id,username,name,given_name,family_name,identities" {
					t.Errorf("unexpected fields: %s", fields)
				}
				if !tt.emailTerm && strings.Contains(req.URL.RawQuery, "email") {
					t.Errorf("a search by name must not name an email: %s", req.URL.RawQuery)
				}
				if strings.Contains(req.URL.Query().Get("q"), "identities.provider") {
					t.Errorf("a linked email is matched on any identity: %s", req.URL.Query().Get("q"))
				}
			}
		})
	}

	t.Run("user.search is unchanged", func(t *testing.T) {
		api := &fakeManagementAPI{body: `[]`}
		_, search := newTestAccountSearch(api, &recordingAuthorizer{})

		if _, err := search.SearchUsers(context.Background(), "token", "jdoe", 10); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		want := []string{
			`(name:jdoe* OR given_name:jdoe* OR family_name:jdoe* OR username:jdoe* OR email:jdoe*)` + lfidClause,
			`(username:jdoe OR identities.user_id:"jdoe")` + lfidClause,
		}
		if got := api.sentQueries(); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		for _, req := range api.requests {
			if fields := req.URL.Query().Get("fields"); fields != "user_id,username,name,given_name,family_name,email,email_verified,identities" {
				t.Errorf("unexpected fields: %s", fields)
			}
		}
	})
}

// Only user.search verifies a caller, so the two must never be confused: the
// account search never asks the authorizer, and user.search asks it before it
// looks at the query or calls Auth0.
func TestSearchAccounts_Authorization(t *testing.T) {
	t.Run("the account search never authorizes", func(t *testing.T) {
		authorizer := &recordingAuthorizer{}
		accounts, _ := newTestAccountSearch(&fakeManagementAPI{body: `[]`}, authorizer)

		for _, query := range []string{"jdoe", "joan doe", "jo", "jdoe@example.test"} {
			_, _ = accounts.SearchAccounts(context.Background(), query, 10)
			_ = accounts.ValidateAccountQuery(query)
		}
		if authorizer.calls != 0 {
			t.Fatalf("the authorizer was asked %d times", authorizer.calls)
		}
	})

	t.Run("user.search authorizes before it validates the query", func(t *testing.T) {
		api := &fakeManagementAPI{body: `[]`}
		authorizer := &recordingAuthorizer{err: errors.NewUnauthorized("invalid subject_token")}
		_, search := newTestAccountSearch(api, authorizer)

		_, err := search.SearchUsers(context.Background(), "bad-token", "jo", 10)

		// The refusal is the authorizer's: the malformed query was not looked at.
		var unauthorized errors.Unauthorized
		if !stderrors.As(err, &unauthorized) {
			t.Fatalf("expected Unauthorized, got %T: %v", err, err)
		}
		if authorizer.calls != 1 || api.count() != 0 {
			t.Fatalf("authorizer calls = %d (want 1), Auth0 calls = %d (want 0)", authorizer.calls, api.count())
		}
	})

	t.Run("user.search always authorizes", func(t *testing.T) {
		authorizer := &recordingAuthorizer{}
		_, search := newTestAccountSearch(&fakeManagementAPI{body: `[]`}, authorizer)

		for i, query := range []string{"jdoe", "joan doe", "jo", "jdoe@example.test"} {
			_, _ = search.SearchUsers(context.Background(), "token", query, 10)
			if authorizer.calls != i+1 {
				t.Fatalf("user.search(%q): authorizer calls = %d, want %d", query, authorizer.calls, i+1)
			}
		}
	})
}

func TestSearchAccounts_Results(t *testing.T) {
	var many []string
	for i := range 45 {
		many = append(many, userJSON(fmt.Sprintf("jdoe%02d", i)))
	}

	tests := []struct {
		name  string
		api   *fakeManagementAPI
		query string
		limit int
		want  string
		// userSearchFinds is what user.search finds for the same query: the
		// control that the fake tells the two queries apart.
		userSearchFinds string
	}{
		{name: "no match", api: &fakeManagementAPI{body: `[]`}, query: "nobody"},
		{
			name:  "a limit above the cap returns 20",
			api:   &fakeManagementAPI{body: "[" + strings.Join(many, ",") + "]"},
			query: "joan doe",
			limit: 50,
			want:  "jdoe00,jdoe01,jdoe02,jdoe03,jdoe04,jdoe05,jdoe06,jdoe07,jdoe08,jdoe09,jdoe10,jdoe11,jdoe12,jdoe13,jdoe14,jdoe15,jdoe16,jdoe17,jdoe18,jdoe19",
		},
		{
			name: "an account with no LFID is left out",
			api: &fakeManagementAPI{body: `[
				{"user_id":"github|9","username":"joan-gh","name":"Joan Doe","identities":[{"connection":"github","user_id":"9"}]},
				` + userJSON("jdoe") + `]`},
			query: "joan doe",
			want:  "jdoe",
		},
		{
			// The fake finds this account only through an email clause.
			name: "an account that matches by its email only is not found",
			api: &fakeManagementAPI{respond: func(q string) (int, string) {
				if strings.Contains(q, "email:joan") {
					return http.StatusOK, "[" + userJSON("zed") + "]"
				}
				return http.StatusOK, "[]"
			}},
			query:           "joan",
			userSearchFinds: "zed",
		},
		{
			name: "the exact username is merged in, outside the prefix page",
			api: &fakeManagementAPI{respond: func(q string) (int, string) {
				if strings.HasPrefix(q, "(username:joan OR") {
					return http.StatusOK, "[" + userJSON("joan") + "]"
				}
				return http.StatusOK, "[" + userJSON("joanna") + "]"
			}},
			query: "joan",
			want:  "joan,joanna",
		},
		{
			// Auth0 matches the ID and the connection on different identities.
			name: "an exact hit on another login's ID is left out",
			api: &fakeManagementAPI{respond: func(q string) (int, string) {
				if strings.HasPrefix(q, "(username:4242 OR") {
					return http.StatusOK, `[{"user_id":"github|4242","name":"Alex","identities":[` +
						`{"connection":"github","user_id":4242},` +
						`{"connection":"Username-Password-Authentication","user_id":"alex"}]}]`
				}
				return http.StatusOK, "[]"
			}},
			query: "4242",
		},
		{
			// With the email steps of user.search, zed would come second.
			name: "ranks exact username, username prefix, then the rest, without the email",
			api: &fakeManagementAPI{body: `[
				{"user_id":"auth0|1","name":"Joan Z","email":"joan@example.test","email_verified":true,"identities":[{"connection":"Username-Password-Authentication","user_id":"zed"}]},
				{"user_id":"auth0|2","name":"Joan A","identities":[{"connection":"Username-Password-Authentication","user_id":"abe"}]},
				{"user_id":"auth0|3","name":"Other","identities":[{"connection":"Username-Password-Authentication","user_id":"joanna"}]},
				{"user_id":"auth0|4","name":"Other","identities":[{"connection":"Username-Password-Authentication","user_id":"joan"}]}
			]`},
			query: "joan",
			want:  "joan,joanna,abe,zed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			accounts, search := newTestAccountSearch(tt.api, &recordingAuthorizer{})

			got, err := accounts.SearchAccounts(context.Background(), tt.query, tt.limit)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if usernames(got) != tt.want {
				t.Fatalf("got %q, want %q", usernames(got), tt.want)
			}

			if tt.userSearchFinds != "" {
				users, err := search.SearchUsers(context.Background(), "token", tt.query, tt.limit)
				if err != nil || len(users) != 1 || users[0].Username != tt.userSearchFinds {
					t.Fatalf("control: user.search got %+v, err %v", users, err)
				}
			}
		})
	}
}

// An email term finds an account by its primary email, by prefix, or, for a
// complete address, by the profile email of any linked identity. The search is
// broad on purpose: neither a verified address nor a passwordless identity is
// required. The fake plays Auth0: it returns an account when the query has a
// clause that matches an address the account stores, as stored.
func TestSearchAccounts_EmailTerms(t *testing.T) {
	type stored struct {
		account string
		// root is the primary email; linked are the profile emails of its
		// other identities, in the casing the provider stored.
		root   string
		linked []string
	}
	withLFID := func(username, extra string) string {
		return `{"user_id":"auth0|` + username + `","name":"Jo Doe","identities":[` +
			`{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"` + username + `"}` + extra + `]}`
	}
	auth0 := func(accounts ...stored) *fakeManagementAPI {
		return &fakeManagementAPI{respond: func(q string) (int, string) {
			var found []string
			for _, account := range accounts {
				matched := false
				// The root email is matched by prefix, without regard to case.
				for _, clause := range strings.FieldsFunc(q, func(r rune) bool { return r == ' ' || r == '(' || r == ')' }) {
					if prefix, ok := strings.CutPrefix(clause, "email:"); ok && account.root != "" &&
						strings.HasPrefix(strings.ToLower(account.root), strings.TrimSuffix(prefix, "*")) {
						matched = true
					}
				}
				// A linked email is matched exactly, with regard to case.
				for _, email := range account.linked {
					matched = matched || strings.Contains(q, `identities.profileData.email:"`+email+`"`)
				}
				if matched {
					found = append(found, account.account)
				}
			}
			return http.StatusOK, "[" + strings.Join(found, ",") + "]"
		}}
	}

	passwordless := `,{"connection":"email","provider":"email","user_id":"x","profileData":{"email":"alt@example.test","email_verified":true}}`
	unverified := `,{"connection":"email","provider":"email","user_id":"x","profileData":{"email":"alt@example.test","email_verified":false}}`
	social := `,{"connection":"github","provider":"github","user_id":4242,"profileData":{"email":"alt@example.test"}}`
	mixedCase := `,{"connection":"email","provider":"email","user_id":"x","profileData":{"email":"Alt@Example.test","email_verified":true}}`

	tests := []struct {
		name  string
		api   *fakeManagementAPI
		query string
		want  string
	}{
		{
			name:  "a partial address matches a primary email",
			api:   auth0(stored{account: withLFID("jdoe", ""), root: "JDoe@Example.Test"}),
			query: "jdoe@exa",
			want:  "jdoe",
		},
		{
			name:  "a partial address never matches a linked email",
			api:   auth0(stored{account: withLFID("jdoe", passwordless), root: "primary@example.test", linked: []string{"alt@example.test"}}),
			query: "alt@example",
		},
		{
			name:  "a complete address matches a linked passwordless identity",
			api:   auth0(stored{account: withLFID("jdoe", passwordless), root: "primary@example.test", linked: []string{"alt@example.test"}}),
			query: "alt@example.test",
			want:  "jdoe",
		},
		{
			name:  "a complete address matches a social login's profile email",
			api:   auth0(stored{account: withLFID("jdoe", social), root: "primary@example.test", linked: []string{"alt@example.test"}}),
			query: "alt@example.test",
			want:  "jdoe",
		},
		{
			name:  "an unverified address matches",
			api:   auth0(stored{account: withLFID("jdoe", unverified), root: "primary@example.test", linked: []string{"alt@example.test"}}),
			query: "alt@example.test",
			want:  "jdoe",
		},
		{
			name:  "a linked address stored in mixed case is found",
			api:   auth0(stored{account: withLFID("jdoe", mixedCase), root: "primary@example.test", linked: []string{"Alt@Example.test"}}),
			query: "alt@example.test",
			want:  "jdoe",
		},
		{
			name: "an account with no LFID is left out",
			api: auth0(stored{
				account: `{"user_id":"github|9","name":"Jo Doe","identities":[{"connection":"github","provider":"github","user_id":"9"}]}`,
				root:    "jdoe@example.test",
			}),
			query: "jdoe@example.test",
		},
		{
			name: "only the accounts that hold the address are found",
			api: auth0(
				stored{account: withLFID("jdoe", ""), root: "jdoe@example.test"},
				stored{account: withLFID("other", ""), root: "other@example.test"},
			),
			query: "jdoe@example.test",
			want:  "jdoe",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			accounts, _ := newTestAccountSearch(tt.api, &recordingAuthorizer{})

			got, err := accounts.SearchAccounts(context.Background(), tt.query, 10)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if usernames(got) != tt.want {
				t.Fatalf("got %q, want %q", usernames(got), tt.want)
			}
			// One request: an email term has no exact username lookup.
			if tt.api.count() != 1 {
				t.Fatalf("Auth0 was called %d times, want 1", tt.api.count())
			}
		})
	}
}

// A refused query never reaches Auth0, and ValidateAccountQuery refuses the
// same queries as the search.
func TestSearchAccounts_RefusedQueries(t *testing.T) {
	for _, query := range []string{"jo", "", "aaa bbb ccc ddd eee", "jo_d+oe", "@", "a@"} {
		t.Run(query, func(t *testing.T) {
			api := &fakeManagementAPI{body: `[]`}
			accounts, _ := newTestAccountSearch(api, &recordingAuthorizer{})

			var validation errors.Validation
			if _, err := accounts.SearchAccounts(context.Background(), query, 10); !stderrors.As(err, &validation) {
				t.Fatalf("SearchAccounts: expected a validation error, got %v", err)
			}
			if err := accounts.ValidateAccountQuery(query); !stderrors.As(err, &validation) {
				t.Fatalf("ValidateAccountQuery: expected a validation error, got %v", err)
			}
			if api.count() != 0 {
				t.Fatalf("a refused query must not reach Auth0")
			}
		})
	}

	accounts, _ := newTestAccountSearch(&fakeManagementAPI{}, &recordingAuthorizer{})
	if err := accounts.ValidateAccountQuery("joan doe"); err != nil {
		t.Fatalf("ValidateAccountQuery refused a valid query: %v", err)
	}
}

// Either request of a search can fail, and each failure is the fixed error: a
// throttled exact lookup must not pass for a short list.
func TestSearchAccounts_UpstreamFailure(t *testing.T) {
	exactLookupAnswers := func(status int) *fakeManagementAPI {
		return &fakeManagementAPI{respond: func(q string) (int, string) {
			if strings.HasPrefix(q, "(username:joan OR") {
				return status, `{"message":"failed for joan"}`
			}
			return http.StatusOK, "[" + userJSON("joanna") + "]"
		}}
	}
	failing := map[string]http.RoundTripper{
		"throttled":   &fakeManagementAPI{status: http.StatusTooManyRequests, body: `{"message":"too many requests for joan"}`},
		"unavailable": &fakeManagementAPI{status: http.StatusServiceUnavailable, body: `{"message":"query joan timed out"}`},
		"timed out": roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		}),
		"exact lookup throttled":   exactLookupAnswers(http.StatusTooManyRequests),
		"exact lookup unavailable": exactLookupAnswers(http.StatusServiceUnavailable),
		"exact lookup timed out": roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.Query().Get("q"), "(username:joan OR") {
				return nil, context.DeadlineExceeded
			}
			return exactLookupAnswers(http.StatusOK).RoundTrip(req)
		}),
		// Never reached: this case has no token to send.
		"no token": &fakeManagementAPI{body: `[]`},
	}

	for name, api := range failing {
		t.Run(name, func(t *testing.T) {
			accounts, search := newTestAccountSearch(api, &recordingAuthorizer{})
			if name == "no token" {
				search.tokens = searchTokenSource{err: stderrors.New("boom: client_secret rejected")}
			}

			_, err := accounts.SearchAccounts(context.Background(), "joan", 10)

			var unavailable errors.ServiceUnavailable
			if !stderrors.As(err, &unavailable) {
				t.Fatalf("expected ServiceUnavailable, got %T: %v", err, err)
			}
			if err.Error() != "user account search is unavailable" {
				t.Fatalf("the error must be the fixed text, got %q", err.Error())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// searchMessage is a request on the account search subject.
type searchMessage struct{ data string }

func (m searchMessage) Subject() string      { return constants.UserAccountSearchSubject }
func (m searchMessage) Data() []byte         { return []byte(m.data) }
func (m searchMessage) Respond([]byte) error { return nil }

// The subject from request to reply, over this adapter, with logging at debug
// and spans recorded: no log line and no span holds the query or what it
// found.
func TestSearchAccounts_SubjectReplies(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	joan := `{"user_id":"auth0|1","username":"jmarker","name":"Joan Marker","email":"jmarker@example.test","email_verified":true,` +
		`"identities":[{"connection":"Username-Password-Authentication","user_id":"jmarker"}]}`
	tests := []struct {
		name      string
		payload   string
		api       *fakeManagementAPI
		wantReply string
		wantCalls int
	}{
		{name: "a full name", payload: `{"query":"Joan Marker"}`, api: &fakeManagementAPI{body: "[" + joan + "]"}, wantReply: `{"success":true,"users":[{"username":"jmarker","name":"Joan Marker"}]}`, wantCalls: 1},
		{name: "one given name", payload: `{"query":"joan"}`, api: &fakeManagementAPI{body: "[" + joan + "]"}, wantReply: `{"success":true,"users":[{"username":"jmarker","name":"Joan Marker"}]}`, wantCalls: 2},
		{name: "a username prefix", payload: `{"query":"jmar"}`, api: &fakeManagementAPI{body: "[" + joan + "]"}, wantReply: `{"success":true,"users":[{"username":"jmarker","name":"Joan Marker"}]}`, wantCalls: 2},
		{name: "an email address", payload: `{"query":"JMarker@Example.Test"}`, api: &fakeManagementAPI{body: "[" + joan + "]"}, wantReply: `{"success":true,"users":[{"username":"jmarker","name":"Joan Marker"}]}`, wantCalls: 1},
		{name: "part of an email address", payload: `{"query":"jmarker@exa"}`, api: &fakeManagementAPI{body: "[" + joan + "]"}, wantReply: `{"success":true,"users":[{"username":"jmarker","name":"Joan Marker"}]}`, wantCalls: 1},
		{name: "a two-letter query", payload: `{"query":"jm"}`, api: &fakeManagementAPI{}, wantReply: `{"success":false,"error":"invalid request"}`},
		{name: "no match", payload: `{"query":"marker"}`, api: &fakeManagementAPI{body: `[]`}, wantReply: `{"success":true,"users":[]}`, wantCalls: 2},
		{name: "Auth0 fails", payload: `{"query":"joan marker"}`, api: &fakeManagementAPI{status: http.StatusBadRequest, body: `{"message":"invalid query for marker"}`}, wantReply: `{"success":false,"error":"user account search is unavailable"}`, wantCalls: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			accounts, search := newTestAccountSearch(tt.api, &recordingAuthorizer{})
			search.httpClient = newUserSearchHTTPClient(tt.api, otelhttp.WithTracerProvider(provider))
			handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountSearcherForMessageHandler(accounts))

			reply, err := handler.SearchUserAccounts(context.Background(), searchMessage{data: tt.payload})
			if err != nil {
				t.Fatalf("handler must reply, not return an error: %v", err)
			}
			if string(reply) != tt.wantReply {
				t.Fatalf("reply = %s, want %s", reply, tt.wantReply)
			}
			if tt.api.count() != tt.wantCalls {
				t.Fatalf("Auth0 was called %d times, want %d", tt.api.count(), tt.wantCalls)
			}
		})
	}

	got := logs.String()
	for _, absent := range []string{"marker", "Marker", "joan", "Joan", "jmar"} {
		if strings.Contains(got, absent) {
			t.Errorf("logs hold %q:\n%s", absent, got)
		}
	}
	// The record of a search holds the number of terms and of results, and no caller.
	if !strings.Contains(got, `"msg":"user account search","terms":2,"results":1}`) {
		t.Errorf("expected the search record with its two counts, got:\n%s", got)
	}
	if n := len(recorder.Ended()); n != 0 {
		t.Errorf("expected no span for the search requests, got %d", n)
	}
}

// The account search returns usernames and names only, also for an account
// whose profile holds an organization, a job title and a country, and asks
// the identity provider for no profile field.
func TestSearchAccounts_ReturnsNoProfileField(t *testing.T) {
	api := &fakeManagementAPI{body: `[{"user_id":"auth0|jdoe","username":"jdoe","name":"Joan Doe",` +
		`"identities":[{"connection":"Username-Password-Authentication","user_id":"jdoe"}],` +
		`"user_metadata":{"name":"Joan Doe","organization":"Example Corp","job_title":"Engineer","country":"Spain"}}]`}
	accounts, _ := newTestAccountSearch(api, &recordingAuthorizer{})
	handler := service.NewMessageHandlerOrchestrator(service.WithUserAccountSearcherForMessageHandler(accounts))

	reply, err := handler.SearchUserAccounts(context.Background(), searchMessage{data: `{"query":"joan doe"}`})

	if err != nil {
		t.Fatalf("handler must reply, not return an error: %v", err)
	}
	if want := `{"success":true,"users":[{"username":"jdoe","name":"Joan Doe"}]}`; string(reply) != want {
		t.Fatalf("reply = %s, want %s", reply, want)
	}
	if api.count() == 0 {
		t.Fatal("the fixture must reach Auth0 for the test to mean anything")
	}
	for _, req := range api.requests {
		if fields := req.URL.Query().Get("fields"); fields != "user_id,username,name,given_name,family_name,identities" {
			t.Fatalf("fields = %q: the account search must ask for no profile field", fields)
		}
	}
}

// TestQuoteLuceneValue pins the quoted form of an exact value: only the
// backslash and the quote are escaped, and every other character stays as it
// is, query operators and spaces included.
func TestQuoteLuceneValue(t *testing.T) {
	for value, want := range map[string]string{
		`jdoe`:   `"jdoe"`,
		`jo\doe`: `"jo\\doe"`,
		`jo"doe`: `"jo\"doe"`,
		`a+b`:    `"a+b"`,
		`a*b`:    `"a*b"`,
		`jo doe`: `"jo doe"`,
	} {
		if got := quoteLuceneValue(value); got != want {
			t.Errorf("quoteLuceneValue(%q) = %s, want %s", value, got, want)
		}
	}
}

// TestBuildExactUsernameQuery pins that each half of the exact LFID lookup
// gets the escaping of its context: the bare username is operator-escaped,
// the quoted identity ID is quote-escaped.
func TestBuildExactUsernameQuery(t *testing.T) {
	for term, want := range map[string]string{
		"jdoe":  `(username:jdoe OR identities.user_id:"jdoe")` + lfidClause,
		"a-b":   `(username:a\-b OR identities.user_id:"a-b")` + lfidClause,
		"a+b.c": `(username:a\+b.c OR identities.user_id:"a+b.c")` + lfidClause,
	} {
		if got := buildExactUsernameQuery(term); got != want {
			t.Errorf("buildExactUsernameQuery(%q) =\n%s\nwant\n%s", term, got, want)
		}
	}
}

// TestIsCompleteEmailAddress pins the sanity gate that decides whether an
// email term may match a linked identity exactly.
func TestIsCompleteEmailAddress(t *testing.T) {
	for term, want := range map[string]bool{
		"jdoe@example.test":          true,
		"a+b@x.com":                  true,
		"jdoe@exa":                   false, // no dotted domain
		"jdoe@":                      false,
		"@example.test":              false,
		"jo doe <jdoe@example.test>": false, // a display name
		"jdoe@example.":              false,
	} {
		if got := isCompleteEmailAddress(term); got != want {
			t.Errorf("isCompleteEmailAddress(%q) = %v, want %v", term, got, want)
		}
	}
}

// TestUserAccountEmailClause pins the clause of an email term. A partial
// address is a prefix on the root email only. A complete address adds an
// exact, quoted match on the profile email of any linked identity, in each
// casing, and "+" is escaped in the bare clause and left as it is in the
// quoted ones.
func TestUserAccountEmailClause(t *testing.T) {
	if got, want := userAccountEmailClause("jdoe@exa"), `email:jdoe@exa*`; got != want {
		t.Errorf("a partial address: got %s, want %s", got, want)
	}

	got := userAccountEmailClause("a+b@x.com")
	alternatives := strings.Split(strings.TrimSuffix(strings.TrimPrefix(got, "("), ")"), " OR ")
	if !strings.HasPrefix(got, "(") || !strings.HasSuffix(got, ")") || len(alternatives) < 3 {
		t.Fatalf("a complete address must be a parenthesized OR group: %s", got)
	}
	if alternatives[0] != `email:a\+b@x.com*` {
		t.Errorf("the root clause: got %s", alternatives[0])
	}
	seen := map[string]bool{}
	for _, alternative := range alternatives[1:] {
		value := strings.TrimPrefix(alternative, "identities.profileData.email:")
		if value == alternative || !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) || strings.Contains(value, `\`) {
			t.Errorf("a linked email is matched as a quoted exact value, with no operator escaping: %s", alternative)
		}
		if !strings.EqualFold(value, `"a+b@x.com"`) {
			t.Errorf("a casing variant must be the same address: %s", alternative)
		}
		seen[value] = true
	}
	for _, casing := range []string{`"a+b@x.com"`, `"A+B@X.COM"`} {
		if !seen[casing] {
			t.Errorf("the casing %s is not searched: %s", casing, got)
		}
	}
}

// TestBuildUserAccountSearchQuery pins how the terms of an account search are
// joined: one clause for each term, AND-ed, then the LFID connection clause.
func TestBuildUserAccountSearchQuery(t *testing.T) {
	got := buildUserAccountSearchQuery([]string{"joan", "jdoe@exa"})
	want := `(name:joan* OR given_name:joan* OR family_name:joan* OR username:joan*)` +
		` AND email:jdoe@exa*` + lfidClause
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
