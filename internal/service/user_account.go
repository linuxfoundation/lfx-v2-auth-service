// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/api"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/log"
)

// The account read and the account search verify no token, so only this
// service bounds how often they reach the identity provider. They share these
// bounds, per process. docs/subjects/user_account.md states each number and
// its reason: change them together.
const (
	// userAccountRatePerSecond and userAccountRateBurst are the token bucket
	// of the two subjects: the sustained rate, and what a quiet spell saves up.
	userAccountRatePerSecond = 1
	userAccountRateBurst     = 5

	// userAccountTokenWait is the longest a request waits for a token.
	userAccountTokenWait = 2 * time.Second

	// userAccountTimeout bounds one request from the start of its handler, the
	// wait for a token included.
	userAccountTimeout = 10 * time.Second
)

const (
	userAccountUserIDMaxBytes       = 255
	userAccountUsernameMaxLength    = 128
	userAccountSearchMaxQueryLength = 200
)

// genericOAuth2Provider is the provider Auth0 records for every login on a
// generic OAuth2 connection; only the connection's name tells them apart.
const genericOAuth2Provider = "oauth2"

// githubProvider is the only provider whose handle the account read returns.
const githubProvider = "github"

// The failures of the account lookup that do not come from the identity
// provider. They are logged, never sent.
var (
	errUserAccountNoReader    = errors.New("no user reader is configured")
	errUserAccountNoSearcher  = errors.New("no user account searcher is configured")
	errUserAccountRateLimited = errors.New("the account lookup rate limit is reached")
)

// userAccountLimiter is the token bucket the account read and the account
// search share.
type userAccountLimiter struct {
	mu sync.Mutex
	// full is when the bucket is full again if nothing more is taken.
	full time.Time
	now  func() time.Time
	// sleep waits for d, reporting false when the context ended first. A field
	// so tests need not wait.
	sleep func(ctx context.Context, d time.Duration) bool
}

func newUserAccountLimiter() *userAccountLimiter {
	return &userAccountLimiter{now: time.Now, sleep: sleepContext}
}

// sleepContext waits for d, reporting false when the context ended first.
func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// take takes one token, waiting for it at most userAccountTokenWait, and
// reports whether it got one. A request whose token cannot arrive within that
// wait is refused at once and takes nothing, so refused requests never delay
// the ones behind them. A request whose context ends while it waits keeps the
// token it was waiting for.
func (l *userAccountLimiter) take(ctx context.Context) bool {
	const interval = time.Second / userAccountRatePerSecond

	l.mu.Lock()
	now := l.now()
	if l.full.Before(now) {
		l.full = now
	}
	// The bucket is empty while it is a whole burst away from full.
	wait := l.full.Sub(now) - (userAccountRateBurst-1)*interval
	if wait > userAccountTokenWait {
		l.mu.Unlock()
		return false
	}
	l.full = l.full.Add(interval)
	l.mu.Unlock()

	return wait <= 0 || l.sleep(ctx, wait)
}

// userAccountFailureLevel is the log level of an account lookup that replied
// unavailable. This service's own refusals are expected states, not faults;
// an adapter's error keeps the level its type has everywhere else.
func userAccountFailureLevel(err error) slog.Level {
	if errors.Is(err, errUserAccountRateLimited) || errors.Is(err, errUserAccountNoReader) || errors.Is(err, errUserAccountNoSearcher) {
		return slog.LevelWarn
	}
	return log.LevelForError(err)
}

// decodeUserAccountRequest decodes the body of an account lookup request. A
// body that is not valid UTF-8 is not JSON, and is refused here: the decoder
// would replace the invalid bytes and let the repaired value through.
func decodeUserAccountRequest(data []byte, request any) bool {
	return utf8.Valid(data) && json.Unmarshal(data, request) == nil
}

// userAccountLookup is a valid account read request: the one field that was
// set, and which one it was.
type userAccountLookup struct {
	by    string
	value string
}

// parseUserAccountReadRequest validates the body of an account read. It reads
// two typed fields and never takes a value for a token, so a username or a
// user ID is read as what it is, whatever its shape.
func parseUserAccountReadRequest(data []byte) (userAccountLookup, bool) {
	// Raw, so that a field counts as set when its key is present, whatever its
	// value: an empty or null field beside the other one is two fields.
	var request struct {
		UserID   json.RawMessage `json:"user_id"`
		Username json.RawMessage `json:"username"`
	}
	if !decodeUserAccountRequest(data, &request) {
		return userAccountLookup{}, false
	}

	var value string
	switch {
	case request.UserID != nil && request.Username == nil:
		if json.Unmarshal(request.UserID, &value) != nil {
			return userAccountLookup{}, false
		}
		userID := strings.TrimSpace(value)
		return userAccountLookup{by: "user_id", value: userID}, isUserAccountUserID(userID)
	case request.Username != nil && request.UserID == nil:
		if json.Unmarshal(request.Username, &value) != nil {
			return userAccountLookup{}, false
		}
		username := strings.TrimSpace(value)
		return userAccountLookup{by: "username", value: username}, isUserAccountUsername(username)
	}
	return userAccountLookup{}, false
}

// isUserAccountUserID reports whether s may be read as a user ID. The ID
// becomes a URL path segment, so three shapes no backend issues are refused:
// "." and "..", which name another resource there, and a "by-" prefix, which
// reads as a lookup route and not as the ID of a record.
func isUserAccountUserID(s string) bool {
	if s == "" || len(s) > userAccountUserIDMaxBytes || s == "." || s == ".." || strings.HasPrefix(s, "by-") {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// isUserAccountUsername reports whether s may be looked up as an LF username.
// Usernames issued long ago hold almost any character, spaces included, so
// only control characters are refused: the Auth0 reader of the account read
// sends the value quoted, as an exact value, never as query syntax.
func isUserAccountUsername(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > userAccountUsernameMaxLength {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// GetUserAccount handles lfx.auth-service.user_account.read: one account's LF
// username, display name, organization, job title, country, emails, linked
// logins, administrator block and block of sign-in after failed attempts, for
// a trusted internal service that names the account by user ID or LF username.
//
// No token is read or verified: the bus carries no caller identity, so the
// calling service authorizes the person. A failure replies one of three fixed
// strings, so nothing from the identity provider and no input value is sent.
func (m *messageHandlerOrchestrator) GetUserAccount(ctx context.Context, msg port.TransportMessenger) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, m.userAccountTimeout)
	defer cancel()

	reply := func(response api.UserAccountReadResponse) ([]byte, error) {
		responseJSON, err := json.Marshal(response)
		if err != nil {
			return m.errorResponse(api.ErrUserAccountReadUnavailable), nil
		}
		return responseJSON, nil
	}

	lookup, valid := parseUserAccountReadRequest(msg.Data())
	if !valid {
		slog.InfoContext(ctx, "user account read", "outcome", "invalid")
		return reply(api.UserAccountReadResponse{Error: api.ErrInvalidRequest})
	}

	user, signInBlocked, err := m.readUserAccount(ctx, lookup)
	if err != nil {
		// Decided before every other failure, so a provider failure is never
		// reported as a missing account.
		var notFound errs.NotFound
		if errors.As(err, &notFound) {
			slog.InfoContext(ctx, "user account read", "by", lookup.by, "outcome", "not_found", "error", err)
			return reply(api.UserAccountReadResponse{Error: api.ErrUserNotFound})
		}

		slog.Log(ctx, userAccountFailureLevel(err), "user account read",
			"by", lookup.by,
			"outcome", "unavailable",
			"error", err,
		)
		return reply(api.UserAccountReadResponse{Error: api.ErrUserAccountReadUnavailable})
	}

	slog.InfoContext(ctx, "user account read",
		"by", lookup.by,
		"outcome", "found",
		"identities", len(user.Identities),
	)
	return reply(api.UserAccountReadResponse{Success: true, Data: toUserAccount(user, signInBlocked)})
}

// readUserAccount reads the current record of the account a valid request
// names, and whether sign-in to it is blocked after failed attempts, which is
// nil when that is not known. A username is first resolved by search, which
// only finds the account: the record always comes from GetUser, which the
// identity provider answers consistently, so a block set a moment ago shows.
func (m *messageHandlerOrchestrator) readUserAccount(ctx context.Context, lookup userAccountLookup) (*model.User, *bool, error) {
	var reader port.UserAccountReader
	switch {
	case m.userAccountReader != nil:
		reader = m.userAccountReader
	case m.userReader != nil:
		reader = m.userReader
	default:
		return nil, nil, errUserAccountNoReader
	}
	if !m.userAccountLimiter.take(ctx) {
		return nil, nil, errUserAccountRateLimited
	}

	// The Auth0 adapter reads by UserID, the Authelia one by Sub.
	target := &model.User{UserID: lookup.value, Sub: lookup.value}
	if lookup.by == "username" {
		found, err := reader.SearchUser(ctx, &model.User{Username: lookup.value}, constants.CriteriaTypeUsername)
		if err != nil {
			return nil, nil, err
		}
		target = found
	}

	user, err := reader.GetUser(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	// The search and the read are two moments: a record that no longer holds
	// the username when it is read is another account's, not the one asked for.
	if lookup.by == "username" && userAccountUsername(user) != lookup.value {
		return nil, nil, errs.NewNotFound("the record no longer holds the username")
	}
	return user, readUserAccountSignInBlocked(ctx, reader, user), nil
}

// readUserAccountSignInBlocked asks the reader that read the record whether
// sign-in to the account is blocked after failed attempts, with one more
// request to the identity provider, sent once. It returns nil when that is not
// known: the reader's backend has no such state, or the request failed.
//
// A failure never fails the account read. It is logged once, as a warning,
// with the kind of failure and nothing of the account or of a block.
func readUserAccountSignInBlocked(ctx context.Context, reader port.UserAccountReader, user *model.User) *bool {
	blocks, ok := reader.(port.UserSignInBlockReader)
	if !ok {
		return nil
	}

	blocked, err := blocks.SignInBlocked(ctx, user)
	if err != nil {
		slog.WarnContext(ctx, "user account sign-in block is not known", "error", err)
		return nil
	}
	return &blocked
}

// toUserAccount maps a user record to the reply of the account read.
// signInBlocked is nil when it is not known, and is then left out.
func toUserAccount(user *model.User, signInBlocked *bool) *api.UserAccount {
	account := &api.UserAccount{
		Username: userAccountUsername(user),
		Emails:   userAccountEmails(user),
		Logins:   userAccountLogins(user),
	}
	if profile := user.UserMetadata; profile != nil {
		// The profile's name, as user_metadata.read returns it: a login's own
		// display name is never used.
		if profile.Name != nil {
			account.Name = *profile.Name
		}
		// The only other profile fields of the reply: every other one stays
		// out, whatever the record holds.
		account.Organization = userAccountProfileValue(profile.Organization)
		account.JobTitle = userAccountProfileValue(profile.JobTitle)
		account.Country = userAccountProfileValue(profile.Country)
	}
	if user.Blocked != nil {
		blocked := *user.Blocked
		account.Blocked = &blocked
	}
	account.SignInBlocked = signInBlocked
	return account
}

// userAccountProfileValue returns a value of the account's profile as the
// account read sends it: what user_metadata.read returns, without surrounding
// white space, and empty when the profile has none. The value is what the
// person entered: its case and its form are kept.
func userAccountProfileValue(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

// userAccountUsername returns the LF username: the ID of the identity on the
// LF database connection, as user.search takes it. The record's own username
// stands in only when the record has no such identity and its primary login is
// none of its other identities: when it is one, the record's username is that
// login's, not an LF username.
func userAccountUsername(user *model.User) string {
	primaryIsAnotherLogin := false
	for _, identity := range user.Identities {
		if identity.Connection == constants.Auth0UsernamePasswordConnection {
			if identity.IdentityID != "" {
				return identity.IdentityID
			}
			continue
		}
		if identity.Provider+"|"+identity.IdentityID == user.UserID {
			primaryIsAnotherLogin = true
		}
	}
	if primaryIsAnotherLogin {
		return ""
	}
	return user.Username
}

// userAccountEmails lists the account's emails by the definition of
// user_emails.read (the primary email, then every identity on the email
// connection) and adds the verified mark of the primary. An address equal to
// the primary is listed once, as the primary, which is then verified when
// either the record or that identity says so: the rule of ownsVerifiedEmail.
func userAccountEmails(user *model.User) []api.UserAccountEmail {
	primary := strings.TrimSpace(user.PrimaryEmail)
	primaryVerified := user.PrimaryEmailVerified

	linked := make([]api.UserAccountEmail, 0, len(user.Identities))
	for _, identity := range user.Identities {
		if identity.Connection != constants.EmailConnection || identity.Email == "" {
			continue
		}
		if primary != "" && strings.EqualFold(strings.TrimSpace(identity.Email), primary) {
			primaryVerified = primaryVerified || identity.EmailVerified
			continue
		}
		linked = append(linked, api.UserAccountEmail{Email: identity.Email, Verified: identity.EmailVerified})
	}

	if primary == "" {
		return linked
	}
	return append([]api.UserAccountEmail{{Email: user.PrimaryEmail, Primary: true, Verified: primaryVerified}}, linked...)
}

// userAccountLogins lists the logins linked to the account, in the provider's
// order, without the LF database login and the linked emails, which the reply
// shows as username and emails.
func userAccountLogins(user *model.User) []api.UserAccountLogin {
	logins := make([]api.UserAccountLogin, 0, len(user.Identities))
	for _, identity := range user.Identities {
		if identity.Connection == constants.EmailConnection || identity.Connection == constants.Auth0UsernamePasswordConnection {
			continue
		}

		login := api.UserAccountLogin{Provider: identity.Provider}
		if identity.Provider == genericOAuth2Provider && identity.Connection != "" {
			login.Provider = identity.Connection
		}
		if identity.Provider == githubProvider {
			login.Handle = identity.Nickname
			// The identity provider keeps the primary login's profile on the
			// record itself, not on the identity.
			if login.Handle == "" && identity.Provider+"|"+identity.IdentityID == user.UserID {
				login.Handle = user.Nickname
			}
		}
		logins = append(logins, login)
	}
	return logins
}

// SearchUserAccounts handles lfx.auth-service.user_account.search: it finds LF
// accounts by name, by the start of an LF username or by email address, for a
// trusted internal service, and returns usernames and names only.
//
// No token is read or verified: the calling service authorizes the person.
// The query is never logged. A failure replies one of two fixed strings.
func (m *messageHandlerOrchestrator) SearchUserAccounts(ctx context.Context, msg port.TransportMessenger) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, m.userAccountTimeout)
	defer cancel()

	reply := func(response api.UserAccountSearchResponse) ([]byte, error) {
		responseJSON, err := json.Marshal(response)
		if err != nil {
			return m.errorResponse(api.ErrUserAccountSearchUnavailable), nil
		}
		return responseJSON, nil
	}
	invalid := func() ([]byte, error) {
		slog.InfoContext(ctx, "user account search", "outcome", "invalid")
		return reply(api.UserAccountSearchResponse{Error: api.ErrInvalidRequest})
	}
	unavailable := func(err error) ([]byte, error) {
		slog.Log(ctx, userAccountFailureLevel(err), "user account search",
			"outcome", "unavailable",
			"error", err,
		)
		return reply(api.UserAccountSearchResponse{Error: api.ErrUserAccountSearchUnavailable})
	}

	var request api.UserAccountSearchRequest
	if !decodeUserAccountRequest(msg.Data(), &request) {
		return invalid()
	}

	query := strings.TrimSpace(request.Query)
	if query == "" || utf8.RuneCountInString(query) > userAccountSearchMaxQueryLength {
		return invalid()
	}

	if m.userAccountSearcher == nil {
		return unavailable(errUserAccountNoSearcher)
	}

	// Checked before a token is taken, so a refused query costs nothing and is
	// never answered as unavailable.
	if err := m.userAccountSearcher.ValidateAccountQuery(query); err != nil {
		return invalid()
	}

	if !m.userAccountLimiter.take(ctx) {
		return unavailable(errUserAccountRateLimited)
	}

	matches, err := m.userAccountSearcher.SearchAccounts(ctx, query, request.Limit)
	if err != nil {
		var validation errs.Validation
		if errors.As(err, &validation) {
			return invalid()
		}
		return unavailable(err)
	}

	users := make([]api.UserAccountMatch, 0, len(matches))
	for _, match := range matches {
		user := api.UserAccountMatch{Username: match.Username}
		// An account with no name can carry its email address in the name
		// field, and this reply holds no email address.
		if !strings.Contains(match.Name, "@") {
			user.Name = match.Name
		}
		users = append(users, user)
	}
	return reply(api.UserAccountSearchResponse{Success: true, Users: users})
}
