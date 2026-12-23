// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

const (
	usernamePasswordAuthenticationFilter = constants.Auth0UsernamePasswordConnection
	emailAuthenticationFilter            = constants.EmailConnection
)

var (
	// criteriaEndpointMapping is a map of criteria types and their corresponding API endpoints
	criteriaEndpointMapping = map[string]string{
		constants.CriteriaTypeEmail:          "users-by-email?email=%s",
		constants.CriteriaTypeUsername:       `users?q=%s&search_engine=v3`,
		constants.CriteriaTypeAlternateEmail: `users?q=identities.profileData.email:%s&search_engine=v3`,
	}
)

type userFilterer interface {
	Endpoint(ctx context.Context) string
	Args(ctx context.Context) []any
	Filter(ctx context.Context, auth0User *Auth0User) (bool, error)
}

// usernameFilter finds the account that holds one exact username. The query
// searches the root username and the database identity id, because a legacy
// username such as one with a space is held only in the root username: Auth0
// stores a generated hash as its identity id (#2483).
type usernameFilter struct {
	user *model.User
}

func (u *usernameFilter) Endpoint(ctx context.Context) string {
	return criteriaEndpointMapping[constants.CriteriaTypeUsername]
}

func (u *usernameFilter) Args(ctx context.Context) []any {
	return []any{url.QueryEscape(usernameLookupQuery(u.user.Username))}
}

// usernameLookupQuery searches the root username and the database identity id
// for one whole username. Both halves are quoted, because a legacy username can
// hold a space and a bare term would end at it. buildExactUsernameQuery leaves
// the root username bare, which is safe only for its caller: user search passes
// it one term that never holds a space.
func usernameLookupQuery(username string) string {
	quoted := quoteLuceneValue(username)
	return fmt.Sprintf(`(username:%s OR identities.user_id:%s) AND identities.connection:%q`,
		quoted, quoted, constants.Auth0UsernamePasswordConnection)
}

// Filter accepts the account whose root username, or whose
// Username-Password-Authentication identity id, equals the requested username
// exactly, case included. The root username counts only when the primary
// identity is the database connection: otherwise it is another connection's
// username, not an LFID (see ReadProvisioningState). Auth0 matches the query
// fields on any identity, so another account can be returned too; it is skipped
// with (false, nil) so that SearchUser checks the next result.
func (u *usernameFilter) Filter(ctx context.Context, auth0User *Auth0User) (bool, error) {
	if u.user.Username != "" &&
		strings.HasPrefix(auth0User.UserID, databaseUserIDPrefix) &&
		auth0User.Username == u.user.Username {
		return true, nil
	}
	for _, identity := range auth0User.Identities {
		if identity.Connection != usernamePasswordAuthenticationFilter {
			continue
		}
		userID, ok := identity.UserID.(string)
		if ok && userID == u.user.Username {
			u.user.Username = userID
			return true, nil
		}
	}
	slog.DebugContext(ctx, "user found, but it does not hold the requested username",
		"filter", usernamePasswordAuthenticationFilter,
		"username", redaction.Redact(u.user.Username),
	)
	return false, nil
}

type emailFilter struct {
	user *model.User
}

func (e *emailFilter) Endpoint(ctx context.Context) string {
	return criteriaEndpointMapping[constants.CriteriaTypeEmail]
}

func (e *emailFilter) Args(ctx context.Context) []any {
	return []any{url.QueryEscape(e.user.PrimaryEmail)}
}

// hasVerifiedEmail reports whether auth0User has proven ownership of email:
// either Auth0's root email_verified flag is set for a matching root email, or
// a linked passwordless email identity (OTP-proven) reports email_verified for
// it. Social and enterprise identities are login methods, not proof of an
// address, so they are not accepted here. Matching is case-insensitive.
func hasVerifiedEmail(auth0User *Auth0User, email string) bool {
	if strings.TrimSpace(email) == "" {
		return false
	}
	if auth0User.EmailVerified && strings.EqualFold(auth0User.Email, email) {
		return true
	}
	for _, identity := range auth0User.Identities {
		if identity.Connection == emailAuthenticationFilter &&
			identity.ProfileData != nil &&
			identity.ProfileData.EmailVerified &&
			strings.EqualFold(identity.ProfileData.Email, email) {
			return true
		}
	}
	return false
}

func (e *emailFilter) Filter(ctx context.Context, auth0User *Auth0User) (bool, error) {
	// A root email can be set by anyone at signup and is only proof of ownership
	// once verified, so an unverified match must never resolve to this user.
	if !hasVerifiedEmail(auth0User, e.user.PrimaryEmail) {
		slog.DebugContext(ctx, "user found, but the email is not verified",
			"email", redaction.RedactEmail(e.user.PrimaryEmail),
		)
		return false, nil
	}
	for _, identity := range auth0User.Identities {
		if identity.Connection == usernamePasswordAuthenticationFilter {
			// At this point, we know that the user is found, but the validation is to
			// make sure the username is from the Username-Password-Authentication connection
			userID, ok := identity.UserID.(string)
			if !ok {
				slog.DebugContext(ctx, "user found, but it's not the correct identity",
					"filter", usernamePasswordAuthenticationFilter,
					"user_id", redaction.Redact(fmt.Sprintf("%v", identity.UserID)),
				)
				return false, nil
			}
			e.user.PrimaryEmail = userID
			return true, nil
		}
	}
	return false, nil
}

type alternateEmailFilter struct {
	user *model.User
}

func (a *alternateEmailFilter) Endpoint(ctx context.Context) string {
	return criteriaEndpointMapping[constants.CriteriaTypeAlternateEmail]
}

func (a *alternateEmailFilter) Args(ctx context.Context) []any {
	if len(a.user.AlternateEmails) == 0 {
		return []any{}
	}
	return []any{url.QueryEscape(a.user.AlternateEmails[0].Email)}
}

func (a *alternateEmailFilter) Filter(ctx context.Context, auth0User *Auth0User) (bool, error) {
	for _, identity := range auth0User.Identities {
		if identity.Connection == emailAuthenticationFilter {
			for _, alternateEmail := range a.user.AlternateEmails {
				// Only a verified identity proves ownership of the address.
				if identity.ProfileData != nil &&
					identity.ProfileData.EmailVerified &&
					strings.EqualFold(alternateEmail.Email, identity.ProfileData.Email) {
					slog.DebugContext(ctx, "user found, and it's the correct identity",
						"filter", emailAuthenticationFilter,
						"identity_email", redaction.RedactEmail(identity.ProfileData.Email),
						"identity_email_verified", identity.ProfileData.EmailVerified,
					)
					auth0User.AlternateEmail = append(auth0User.AlternateEmail, Auth0ProfileData{
						Email:         identity.ProfileData.Email,
						EmailVerified: identity.ProfileData.EmailVerified,
					})
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// newUserFilterer creates a new user filterer based on the criteria type
// each filter might have a different way to filter the user, so we need to return the arguments and the filter function
func newUserFilterer(criteriaType string, user *model.User) userFilterer {

	switch criteriaType {

	case constants.CriteriaTypeEmail:
		return &emailFilter{user: user}
	case constants.CriteriaTypeUsername:
		return &usernameFilter{user: user}
	case constants.CriteriaTypeAlternateEmail:
		return &alternateEmailFilter{user: user}
	}
	return nil
}
