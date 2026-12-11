// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/api"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

const (
	// userSearchMinTermLength is the shortest term worth sending to Auth0. Shorter
	// prefixes match too much of the tenant and are slow against its ~2s query limit.
	userSearchMinTermLength = 3
	// userSearchMaxTerms bounds the query length and the cost of the AND-ed
	// clauses. It counts only terms long enough to be searched.
	userSearchMaxTerms = 4
	// userSearchMaxRawFields bounds the words in the input before short ones
	// are dropped.
	userSearchMaxRawFields = 10
	// userSearchMaxQueryLength bounds the raw input before it is tokenized.
	userSearchMaxQueryLength = 200
	// userSearchDefaultLimit and userSearchMaxLimit bound the number of results
	// returned to the caller.
	userSearchDefaultLimit = 10
	userSearchMaxLimit     = 20
	// userSearchFetchFactor over-fetches from Auth0 because results without an
	// LFID are dropped afterwards, so a page of `limit` could otherwise come back short.
	userSearchFetchFactor = 2
	// userSearchTimeout bounds one Management API search call.
	userSearchTimeout = 10 * time.Second
	// userSearchExactFetchSize is how many users the exact lookup asks for; one
	// LFID or email is unique, the margin only covers duplicate-looking data.
	userSearchExactFetchSize = 5

	// errUserSearchUnavailable is the only failure text returned for an
	// upstream problem, so nothing from Auth0 reaches the caller.
	errUserSearchUnavailable = "user search is unavailable"

	// userSearchFields limits the Auth0 response to what the filter and the
	// picker read.
	userSearchFields = "user_id,username,name,given_name,family_name,email,email_verified,identities"

	// userAccountSearchFields limits the Auth0 response of the account search
	// to what it returns or filters on. It asks for no email field: an email
	// term is matched by Auth0 and nothing of it is read back.
	userAccountSearchFields = "user_id,username,name,given_name,family_name,identities"
)

// userSearchQueryFields are the fields a term of user.search is matched
// against, as a prefix.
var userSearchQueryFields = []string{"name", "given_name", "family_name", "username", "email"}

// userAccountSearchQueryFields are the fields a name term of the account
// search is matched against, as a prefix. email is deliberately not one of
// them: a name term must never find an account by part of an email address.
// A term that holds "@" has a clause of its own (see userAccountEmailClause).
var userAccountSearchQueryFields = []string{"name", "given_name", "family_name", "username"}

// subjectAuthorizer verifies an impersonator's subject token and returns its subject.
type subjectAuthorizer interface {
	authorizeSubject(ctx context.Context, subjectToken string) (string, error)
}

// managementTokenSource supplies Auth0 Management API access tokens.
type managementTokenSource interface {
	GetToken(ctx context.Context) (string, error)
}

// userSearch searches Auth0 users for callers allowed to impersonate (see authorizeSubject).
type userSearch struct {
	domain     string
	authorizer subjectAuthorizer
	tokens     managementTokenSource
	httpClient *httpclient.Client
}

// NewUserSearcher creates a user searcher that authorizes callers
// with the given impersonation flow and queries the Auth0 Management API using
// the service's M2M client.
func NewUserSearcher(ctx context.Context, domain string, flow port.Impersonator) (port.UserSearcher, error) {
	authorizer, ok := flow.(subjectAuthorizer)
	if !ok {
		return nil, errors.NewUnexpected("impersonation flow cannot authorize user search")
	}

	tokens, err := NewM2MTokenManager(ctx, Config{Domain: domain})
	if err != nil {
		return nil, fmt.Errorf("failed to create M2M token manager for user search: %w", err)
	}

	return &userSearch{
		domain:     domain,
		authorizer: authorizer,
		tokens:     tokens,
		httpClient: newUserSearchHTTPClient(nil),
	}, nil
}

// newUserSearchHTTPClient builds the Management API client for user search.
// Its requests carry the search terms (names and email addresses of other
// people) in the URL, and client spans record the full URL, so they are kept
// out of traces entirely. base is the transport under the instrumentation
// (nil for the default); extra options exist for tests.
func newUserSearchHTTPClient(base http.RoundTripper, extra ...otelhttp.Option) *httpclient.Client {
	return httpclient.NewClient(userSearchHTTPConfig(base, extra...))
}

// userSearchHTTPConfig is the configuration of the user search's client: no
// retry, and no span for any request.
func userSearchHTTPConfig(base http.RoundTripper, extra ...otelhttp.Option) httpclient.Config {
	options := append([]otelhttp.Option{
		otelhttp.WithFilter(func(*http.Request) bool { return false }),
	}, extra...)
	return httpclient.Config{
		Timeout:     userSearchTimeout,
		Transport:   base,
		OTelOptions: options,
	}
}

// SearchUsers authorizes subjectToken as an impersonator, then returns users
// matching query. The query is never logged by this service: it is free text
// that can contain names and emails.
func (s *userSearch) SearchUsers(ctx context.Context, subjectToken, query string, limit int) ([]model.UserSearchResult, error) {
	// Authorize before anything else so an unauthorized caller learns nothing,
	// not even whether its query was well-formed.
	sub, err := s.authorizer.authorizeSubject(ctx, subjectToken)
	if err != nil {
		return nil, err
	}

	terms, err := parseUserSearchTerms(query)
	if err != nil {
		return nil, err
	}
	limit = clampUserSearchLimit(limit)

	m2mToken, err := s.tokens.GetToken(ctx)
	if err != nil {
		// The wrapped error can carry the token endpoint's response body, so it
		// is logged here and never returned to the caller.
		slog.ErrorContext(ctx, "failed to get M2M token for user search", "error", err)
		return nil, errors.NewServiceUnavailable(errUserSearchUnavailable)
	}

	users, err := s.fetch(ctx, m2mToken, buildUserSearchQuery(terms), limit*userSearchFetchFactor)
	if err != nil {
		return nil, err
	}

	// Auth0 returns an unranked page, so a short exact LFID or email can be
	// missing from it when many accounts share the prefix. Look the exact value
	// up directly and merge it in before ranking. Best effort: the prefix page
	// is already a usable answer.
	if exactQuery, ok := buildExactUserSearchQuery(terms); ok {
		exact, errExact := s.fetch(ctx, m2mToken, exactQuery, userSearchExactFetchSize)
		if errExact != nil {
			slog.WarnContext(ctx, "exact user lookup failed, using prefix results only")
		} else {
			users = mergeAuth0Users(exact, users)
		}
	}

	results := rankUserSearchResults(toImpersonationTargets(users), terms, lfidsByUserID(users))
	if len(results) > limit {
		results = results[:limit]
	}

	slog.InfoContext(ctx, "user search",
		"caller", redaction.Redact(sub),
		"terms", len(terms),
		"results", len(results),
	)
	return results, nil
}

// userAccountSearch searches Auth0 users by name for trusted internal services.
// It is a type of its own, over a userSearch with no authorizer, so that it can
// never stand in for the user search of impersonators, whose every call is
// authorized first.
type userAccountSearch struct {
	search *userSearch
}

// isUserAccountSearchChar reports whether r may appear in a name term of the
// account search: what a name or an LFID holds. It is narrower than
// isUserSearchChar, whose "+" and "_" serve email addresses.
func isUserAccountSearchChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '\''
}

// isUserAccountSearchSeparator reports whether r ends a word of an account
// search query: white space, and the marks that surround an address or a name
// in pasted text and are no part of either.
func isUserAccountSearchSeparator(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`,;:<>()[]"`, r)
}

// parseUserAccountSearchTerms splits a query of the account search into terms
// by the rules of user.search. A word that holds "@" is an email term and is
// kept whole, with every character of the address: splitting it on the
// characters a name cannot hold would search another address. Any other word
// is a name term and is split further on those characters.
func parseUserAccountSearchTerms(query string) ([]string, error) {
	return searchTerms(query, func(lowered string) []string {
		var fields []string
		for _, word := range strings.FieldsFunc(lowered, isUserAccountSearchSeparator) {
			if strings.Contains(word, "@") {
				fields = append(fields, word)
				continue
			}
			fields = append(fields, strings.FieldsFunc(word, func(r rune) bool { return !isUserAccountSearchChar(r) })...)
		}
		return fields
	})
}

// isCompleteEmailAddress reports whether term is a whole, bare email address
// with a dotted domain. It decides whether a term may match a linked
// identity's email, which is matched exactly: it is a sanity gate, not a
// security control.
func isCompleteEmailAddress(term string) bool {
	parsed, err := mail.ParseAddress(term)
	if err != nil || !strings.EqualFold(parsed.Address, term) {
		return false
	}
	domain := term[strings.LastIndex(term, "@")+1:]
	return strings.Contains(strings.Trim(domain, "."), ".")
}

// userAccountEmailClause builds the clause of an email term: a prefix match on
// the root email, which Auth0 matches without regard to case, and, for a
// complete address only, an exact match on the profile email of any linked
// identity, passwordless or social. Auth0 cannot match identity emails
// without regard to case, so the casings a provider commonly stores are
// searched together (see emailCasingVariants). A partial address therefore
// never matches a linked identity.
//
// The match is deliberately broad: this is a search for back-office use, not
// a proof that an address belongs to an account, so neither a verified
// address nor a passwordless identity is required. email_to_sub is the lookup
// that requires verified ownership.
func userAccountEmailClause(term string) string {
	root := "email:" + escapeLucene(term) + "*"
	if !isCompleteEmailAddress(term) {
		return root
	}

	alternatives := []string{root}
	for _, variant := range emailCasingVariants(term) {
		alternatives = append(alternatives, "identities.profileData.email:"+quoteLuceneValue(variant))
	}
	return "(" + strings.Join(alternatives, " OR ") + ")"
}

// buildUserAccountSearchQuery builds the query of the account search: one
// clause for each term, AND-ed, and the LFID connection clause.
func buildUserAccountSearchQuery(terms []string) string {
	clauses := make([]string, 0, len(terms)+1)
	for _, term := range terms {
		if strings.Contains(term, "@") {
			clauses = append(clauses, userAccountEmailClause(term))
			continue
		}
		clauses = append(clauses, prefixClause(escapeLucene(term), userAccountSearchQueryFields))
	}
	clauses = append(clauses, fmt.Sprintf("identities.connection:%q", constants.Auth0UsernamePasswordConnection))
	return strings.Join(clauses, " AND ")
}

// ValidateAccountQuery reports whether SearchAccounts would refuse query,
// without calling Auth0.
func (s *userAccountSearch) ValidateAccountQuery(query string) error {
	_, err := parseUserAccountSearchTerms(query)
	return err
}

// SearchAccounts returns the accounts with an LFID that match query by name,
// by the start of their username, or by an email address. It never returns an
// email. The query is never logged by this service: it is free text that can
// contain names and email addresses.
func (s *userAccountSearch) SearchAccounts(ctx context.Context, query string, limit int) ([]model.UserAccountMatch, error) {
	terms, err := parseUserAccountSearchTerms(query)
	if err != nil {
		return nil, err
	}
	limit = clampUserSearchLimit(limit)

	m2mToken, err := s.search.tokens.GetToken(ctx)
	if err != nil {
		// The wrapped error can carry the token endpoint's response body, so it
		// is logged here and never returned to the caller.
		slog.ErrorContext(ctx, "failed to get M2M token for user account search", "error", err)
		return nil, errors.NewServiceUnavailable(api.ErrUserAccountSearchUnavailable)
	}

	users, err := s.search.fetchFields(ctx, m2mToken, buildUserAccountSearchQuery(terms), userAccountSearchFields, limit*userSearchFetchFactor)
	if err != nil {
		return nil, errors.NewServiceUnavailable(api.ErrUserAccountSearchUnavailable)
	}

	// As in SearchUsers, the unranked prefix page can miss a short exact LFID.
	// Here the exact lookup is by username only, so an email term has none, and
	// its failure fails the search: a caller must be able to tell a throttled
	// search from a short list.
	if len(terms) == 1 && !strings.Contains(terms[0], "@") {
		exact, errExact := s.search.fetchFields(ctx, m2mToken,
			buildExactUsernameQuery(terms[0]), userAccountSearchFields, userSearchExactFetchSize)
		if errExact != nil {
			return nil, errors.NewServiceUnavailable(api.ErrUserAccountSearchUnavailable)
		}
		users = mergeAuth0Users(usersWithUsername(exact, terms[0]), users)
	}

	// The shared ranking has email steps. No email takes part in the order or
	// in the result of this search.
	results := toUserSearchResults(users)
	for i := range results {
		results[i].Email = ""
	}
	results = rankUserSearchResults(results, terms, nil)
	if len(results) > limit {
		results = results[:limit]
	}

	matches := make([]model.UserAccountMatch, len(results))
	for i, result := range results {
		matches[i] = model.UserAccountMatch{Username: result.Username, Name: result.Name}
	}

	slog.InfoContext(ctx, "user account search",
		"terms", len(terms),
		"results", len(matches),
	)
	return matches, nil
}

// usersWithUsername keeps the users whose LFID or root username is username,
// without regard to case. Auth0 matches identities.user_id and
// identities.connection independently, not as one identity, so the exact
// lookup also returns an account whose other login has that ID.
func usersWithUsername(users []Auth0User, username string) []Auth0User {
	kept := make([]Auth0User, 0, len(users))
	for _, user := range users {
		named := strings.EqualFold(user.Username, username)
		for _, identity := range user.Identities {
			if identity.Connection == constants.Auth0UsernamePasswordConnection &&
				strings.EqualFold(databaseIdentityUsername(identity.UserID), username) {
				named = true
			}
		}
		if named {
			kept = append(kept, user)
		}
	}
	return kept
}

// fetch runs one Management API user search for user.search. A failure is
// reported with a fixed message: the upstream body can echo the query.
func (s *userSearch) fetch(ctx context.Context, m2mToken, q string, perPage int) ([]Auth0User, error) {
	return s.fetchFields(ctx, m2mToken, q, userSearchFields, perPage)
}

// fetchFields runs one Management API user search that returns the given
// fields of each user. A failure is reported with a fixed message: the
// upstream body can echo the query.
func (s *userSearch) fetchFields(ctx context.Context, m2mToken, q, fields string, perPage int) ([]Auth0User, error) {
	endpoint := fmt.Sprintf("https://%s/api/v2/users?q=%s&search_engine=v3&per_page=%d&fields=%s&include_fields=true",
		s.domain,
		url.QueryEscape(q),
		perPage,
		url.QueryEscape(fields),
	)

	var users []Auth0User
	statusCode, err := httpclient.NewAPIRequest(
		s.httpClient,
		httpclient.WithMethod(http.MethodGet),
		httpclient.WithURL(endpoint),
		httpclient.WithToken(m2mToken),
		httpclient.WithDescription("user search"),
	).Call(ctx, &users)
	if err != nil {
		// The HTTP client logs a client error (4xx) only at debug level, so a query
		// Auth0 rejects would otherwise leave no trace. Log the status alone: not the
		// query, nor Auth0's message, which can echo it.
		slog.WarnContext(ctx, "user search request to Auth0 failed", "status_code", statusCode)
		return nil, errors.NewServiceUnavailable(errUserSearchUnavailable)
	}
	return users, nil
}

// mergeAuth0Users returns first followed by the users of rest that are not
// already in it, keyed by user_id.
func mergeAuth0Users(first, rest []Auth0User) []Auth0User {
	seen := make(map[string]struct{}, len(first)+len(rest))
	merged := make([]Auth0User, 0, len(first)+len(rest))
	for _, group := range [][]Auth0User{first, rest} {
		for _, user := range group {
			if _, dup := seen[user.UserID]; dup {
				continue
			}
			seen[user.UserID] = struct{}{}
			merged = append(merged, user)
		}
	}
	return merged
}

// clampUserSearchLimit applies the default and the maximum result count.
func clampUserSearchLimit(limit int) int {
	switch {
	case limit <= 0:
		return userSearchDefaultLimit
	case limit > userSearchMaxLimit:
		return userSearchMaxLimit
	}
	return limit
}

// isUserSearchChar reports whether r may appear in a search term. This is an
// allowlist on purpose: Auth0 search is Lucene query_string syntax, which has
// operators that cannot be backslash-escaped (such as the < and > range
// operators), so anything not known to be safe is a separator, not escaped.
func isUserSearchChar(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return true
	}
	switch r {
	case '.', '_', '-', '+', '\'', '@':
		return true
	}
	return false
}

// parseUserSearchTerms splits free-text input into lowercase search terms.
// Characters outside isUserSearchChar separate terms, so "smith, john" is two
// terms. Terms shorter than userSearchMinTermLength are dropped, since the user
// is typically still typing them; at least one longer term must remain.
func parseUserSearchTerms(input string) ([]string, error) {
	return searchTerms(input, func(lowered string) []string {
		return strings.FieldsFunc(lowered, func(r rune) bool { return !isUserSearchChar(r) })
	})
}

// searchTerms applies the rules of parseUserSearchTerms to the words that
// split makes of the lowercased input.
func searchTerms(input string, split func(lowered string) []string) ([]string, error) {
	if utf8.RuneCountInString(input) > userSearchMaxQueryLength {
		return nil, errors.NewValidation("query is too long")
	}

	fields := split(strings.ToLower(input))
	if len(fields) > userSearchMaxRawFields {
		return nil, errors.NewValidation("query has too many words")
	}

	terms := make([]string, 0, len(fields))
	for _, field := range fields {
		if utf8.RuneCountInString(field) >= userSearchMinTermLength {
			terms = append(terms, field)
		}
	}
	if len(terms) == 0 {
		return nil, errors.NewValidation(fmt.Sprintf("query needs at least one term of %d or more characters", userSearchMinTermLength))
	}
	// Only the terms that are searched count towards the cap, so short name
	// particles ("de", "la", "van der") never turn a full name into an error.
	if len(terms) > userSearchMaxTerms {
		return nil, errors.NewValidation(fmt.Sprintf("query has too many terms (maximum %d)", userSearchMaxTerms))
	}
	return terms, nil
}

// luceneSpecialChars are the characters Lucene query syntax treats as operators.
// They are escaped so user input can only ever be a literal prefix.
// Terms of user.search come from the isUserSearchChar allowlist, so only - and
// + reach the escaper there; an email term of the account search keeps every
// character of its address, so any of them can reach it.
const luceneSpecialChars = `+-&|!(){}[]^"~*?:\/`

// escapeLucene backslash-escapes every Lucene operator character in term.
//
// It is for a bare, unquoted term: use it when the value goes straight into
// the query, including before a trailing "*", which is appended outside the
// escaper so that a prefix match is possible. Do not use it for a value that
// goes inside quotes: quoteLuceneValue is for that. It escapes only the
// backslash and the quote, and returns the value already wrapped in quotes.
func escapeLucene(term string) string {
	var b strings.Builder
	for _, r := range term {
		if strings.ContainsRune(luceneSpecialChars, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// buildUserSearchQuery builds an Auth0 v3 search query from validated terms.
// Every term is a prefix match (suffix wildcard) and the terms are AND-ed, so
// "john smith" and "smith john" both find John Smith. A term containing "@" can
// only be an email, so it only searches that field.
//
// The Username-Password-Authentication connection is part of the query so that
// the result page is not filled with accounts that have no LFID. It cannot
// replace the per-result check (see toUserSearchResults): Auth0 matches
// identities.* fields independently, not as one identity.
//
// identities.user_id is deliberately not searched by prefix: Auth0 rejects a
// wildcard on it (400 "operator 'wildcard' is not supported on field
// 'identities.user_id'"), which fails the whole query. An LFID held only in a
// linked database identity is found by typing it exactly, through
// buildExactUserSearchQuery.
func buildUserSearchQuery(terms []string) string {
	clauses := make([]string, 0, len(terms)+1)
	for _, term := range terms {
		escaped := escapeLucene(term)
		if strings.Contains(term, "@") {
			clauses = append(clauses, "email:"+escaped+"*")
			continue
		}
		clauses = append(clauses, prefixClause(escaped, userSearchQueryFields))
	}
	clauses = append(clauses, fmt.Sprintf("identities.connection:%q", constants.Auth0UsernamePasswordConnection))
	return strings.Join(clauses, " AND ")
}

// prefixClause builds the clause of one escaped term: a prefix match on at
// least one of fields.
func prefixClause(escaped string, fields []string) string {
	matches := make([]string, len(fields))
	for i, field := range fields {
		matches[i] = field + ":" + escaped + "*"
	}
	return "(" + strings.Join(matches, " OR ") + ")"
}

// buildExactUserSearchQuery builds the lookup for a query that is a single
// term, which is how an admin types a known LFID or email. It reports false
// for several terms, where there is no single exact value to look up.
func buildExactUserSearchQuery(terms []string) (string, bool) {
	if len(terms) != 1 {
		return "", false
	}
	escaped := escapeLucene(terms[0])
	if strings.Contains(terms[0], "@") {
		return fmt.Sprintf("email:%s AND identities.connection:%q", escaped, constants.Auth0UsernamePasswordConnection), true
	}
	return buildExactUsernameQuery(terms[0]), true
}

// buildExactUsernameQuery builds the lookup of one exact LFID.
//
// An LFID can live in a linked database identity while the root username
// belongs to another primary account, so both fields are searched. The
// identity id is quoted: it is matched as an exact value, so a numeric-looking
// LFID is not read as a number. Each half gets the escaping of its context:
// escapeLucene for the bare username, quoteLuceneValue for the quoted ID.
func buildExactUsernameQuery(term string) string {
	return fmt.Sprintf(`(username:%s OR identities.user_id:%s) AND identities.connection:%q`,
		escapeLucene(term), quoteLuceneValue(term), constants.Auth0UsernamePasswordConnection)
}

// toUserSearchResults maps Auth0 users to search results, keeping only accounts
// that have an LFID: a Username-Password-Authentication identity, which is what
// impersonation resolves.
func toUserSearchResults(users []Auth0User) []model.UserSearchResult {
	return mapUserSearchResults(users, lfidUsername)
}

// toImpersonationTargets maps Auth0 users to the people the impersonation
// picker offers. Unlike toUserSearchResults, the username is the account's
// root username, which is what the LFX access token carries as its username
// claim and what the impersonation exchange matches first. The database
// identity's user_id can differ from it, for example for a legacy username
// that holds a space, so offering the user_id would name a different value
// than the one the platform calls the username. An account with no root
// username falls back to its LFID, and one with no LFID is left out.
func toImpersonationTargets(users []Auth0User) []model.UserSearchResult {
	return mapUserSearchResults(users, func(user *Auth0User) string {
		lfid := lfidUsername(user)
		if lfid == "" {
			return ""
		}
		if root := strings.TrimSpace(user.Username); root != "" {
			return root
		}
		return lfid
	})
}

// lfidsByUserID maps each account's Auth0 user ID to its LFID, leaving out
// accounts that have none.
func lfidsByUserID(users []Auth0User) map[string]string {
	lfids := make(map[string]string, len(users))
	for i := range users {
		if lfid := lfidUsername(&users[i]); lfid != "" {
			lfids[users[i].UserID] = lfid
		}
	}
	return lfids
}

// lfidUsername returns the LFID held in the user_id of the account's database
// identity, or "" when it has none. The root username is not used: for a
// linked account whose primary is another connection it can be that
// connection's username, which does not identify the LFID account. A database
// identity with no usable user_id yields "".
func lfidUsername(user *Auth0User) string {
	for _, identity := range user.Identities {
		if identity.Connection != constants.Auth0UsernamePasswordConnection {
			continue
		}
		if id := databaseIdentityUsername(identity.UserID); id != "" {
			return id
		}
	}
	return ""
}

// mapUserSearchResults maps users to results using usernameOf for the username,
// and leaves out an account for which it returns "".
func mapUserSearchResults(users []Auth0User, usernameOf func(*Auth0User) string) []model.UserSearchResult {
	results := make([]model.UserSearchResult, 0, len(users))
	for i := range users {
		user := &users[i]

		username := usernameOf(user)
		if username == "" {
			continue
		}

		result := model.UserSearchResult{
			UserID:   user.UserID,
			Username: username,
			Name:     displayName(user),
		}
		// A root email can be set by anyone at signup, so only a verified one is shown.
		if user.EmailVerified {
			result.Email = user.Email
		}
		results = append(results, result)
	}
	return results
}

// databaseIdentityUsername returns the LFID held in a database identity's
// user_id, or "" when it is missing, blank, or neither a string nor a number.
func databaseIdentityUsername(userID any) string {
	switch userID.(type) {
	case string, float64:
		return strings.TrimSpace(identityIDString(userID))
	}
	return ""
}

// displayName returns the user's name, falling back to given and family name.
func displayName(user *Auth0User) string {
	if name := strings.TrimSpace(user.Name); name != "" {
		return name
	}
	return strings.TrimSpace(user.GivenName + " " + user.FamilyName)
}

// rankUserSearchResults orders results best match first, since Auth0 does not
// rank: an exact username or email, then a username prefix, then an email
// prefix, then everything else, with ties broken by username for stable output.
//
// lfids maps a result's UserID to its LFID and may be nil. A result's username
// can be its root username while the exact lookup found it by its LFID, so the
// LFID is matched as a username too: otherwise an account found by exactly the
// LFID that was typed would rank below mere prefix matches and could be cut off
// by the result limit.
func rankUserSearchResults(results []model.UserSearchResult, terms []string, lfids map[string]string) []model.UserSearchResult {
	rank := func(r model.UserSearchResult) int {
		best := 4
		username := strings.ToLower(r.Username)
		lfid := strings.ToLower(lfids[r.UserID])
		email := strings.ToLower(r.Email)
		for _, term := range terms {
			var score int
			switch {
			case username == term || (lfid != "" && lfid == term):
				score = 0
			case email != "" && email == term:
				score = 1
			case strings.HasPrefix(username, term) || (lfid != "" && strings.HasPrefix(lfid, term)):
				score = 2
			case email != "" && strings.HasPrefix(email, term):
				score = 3
			default:
				score = 4
			}
			if score < best {
				best = score
			}
		}
		return best
	}

	sort.SliceStable(results, func(i, j int) bool {
		ri, rj := rank(results[i]), rank(results[j])
		if ri != rj {
			return ri < rj
		}
		return results[i].Username < results[j].Username
	})
	return results
}
