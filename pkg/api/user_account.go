// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

// Package api holds the request and reply types of the auth service's
// account lookup subjects, so that a Go consumer on this module's Go version
// or newer imports the contract instead of restating it. The subject names are
// in pkg/constants.
//
// The package imports the standard library only, and must stay that way: a
// consumer that imports it should not inherit the service's dependencies.
package api

// The complete list of error strings the account lookup subjects reply with.
// Each is fixed: no text from the identity provider and no input value is ever
// part of a reply, so a consumer can compare a reply's error with these.
const (
	// ErrInvalidRequest is the reply to a request that breaks the subject's
	// request rules. No call is made to the identity provider for it.
	ErrInvalidRequest = "invalid request"

	// ErrUserNotFound is the reply of the account read when no account matches.
	ErrUserNotFound = "user not found"

	// ErrUserAccountReadUnavailable is the reply of the account read to every
	// failure that is neither an invalid request nor a missing account.
	ErrUserAccountReadUnavailable = "user account read is unavailable"

	// ErrUserAccountSearchUnavailable is the reply of the account search to
	// every failure that is not an invalid request.
	ErrUserAccountSearchUnavailable = "user account search is unavailable"
)

// UserAccountReadRequest is the request of lfx.auth-service.user_account.read.
// Exactly one of the two fields is set.
type UserAccountReadRequest struct {
	// UserID is the account's id at the identity provider.
	UserID string `json:"user_id,omitempty"`
	// Username is the LF username, matched exactly and case-sensitively.
	Username string `json:"username,omitempty"`
}

// UserAccountReadResponse is the reply of lfx.auth-service.user_account.read.
// Data is set when Success is true, Error when it is false.
type UserAccountReadResponse struct {
	Success bool         `json:"success"`
	Data    *UserAccount `json:"data,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// UserAccount is one LF account as the account read returns it.
type UserAccount struct {
	// Username is the LF username. It is omitted when the account has none.
	Username string `json:"username,omitempty"`
	// Name is the display name from the account's profile, the value
	// lfx.auth-service.user_metadata.read returns as name. It is omitted when
	// empty.
	Name string `json:"name,omitempty"`
	// Organization is the organization from the account's profile, the value
	// lfx.auth-service.user_metadata.read returns as organization, without
	// surrounding white space. The person entered it: nothing verifies it. It
	// is omitted when empty.
	Organization string `json:"organization,omitempty"`
	// JobTitle is the job title from the account's profile, the value
	// lfx.auth-service.user_metadata.read returns as job_title, without
	// surrounding white space. The person entered it: nothing verifies it. It
	// is omitted when empty.
	JobTitle string `json:"job_title,omitempty"`
	// Country is the country from the account's profile, the value
	// lfx.auth-service.user_metadata.read returns as country, without
	// surrounding white space. It is in the form the profile holds: the
	// service maps it to no code and no standard name. The person entered it:
	// nothing verifies it. It is omitted when empty.
	Country string `json:"country,omitempty"`
	// Blocked says whether an administrator has blocked the account. It is
	// nil, and omitted, when the identity provider has no such state. A block
	// of sign-in after failed attempts is SignInBlocked.
	Blocked *bool `json:"blocked,omitempty"`
	// SignInBlocked says whether the identity provider holds at least one
	// block of sign-in to the account after failed sign-in attempts. Such a
	// block is for a login identifier of the account and usually for one IP
	// address, so the person may still be able to sign in from another
	// address. The value does not say so: a block of sign-in from every
	// address, which a provider set to lock accounts makes, reads true as
	// well.
	//
	// It is nil, and omitted, when that is not known: the identity provider
	// has no such state, or could not be asked. A missing value never means
	// false.
	SignInBlocked *bool `json:"sign_in_blocked,omitempty"`
	// Emails lists the primary email first, when the account has one, then
	// the linked emails. The service never sends null for it.
	Emails []UserAccountEmail `json:"emails"`
	// Logins lists the linked logins other than the LF login and the linked
	// emails. The service never sends null for it.
	Logins []UserAccountLogin `json:"logins"`
}

// UserAccountEmail is one email address of an account.
type UserAccountEmail struct {
	Email string `json:"email"`
	// Primary is true for the account's primary email, which is always the
	// first entry.
	Primary bool `json:"primary"`
	// Verified says whether the account holds the address as verified.
	Verified bool `json:"verified"`
}

// UserAccountLogin is one login linked to an account.
type UserAccountLogin struct {
	// Provider names the login provider, such as github or google-oauth2.
	Provider string `json:"provider"`
	// Handle is the login name at the provider. It is returned for github
	// only, and omitted when the provider's record has none.
	Handle string `json:"handle,omitempty"`
}

// UserAccountSearchRequest is the request of
// lfx.auth-service.user_account.search.
type UserAccountSearchRequest struct {
	// Query is a name, part of a name, the start of an LF username, or an
	// email address.
	Query string `json:"query"`
	// Limit is the largest number of matches to return. Zero asks for the
	// service's default.
	Limit int `json:"limit,omitempty"`
}

// UserAccountSearchResponse is the reply of
// lfx.auth-service.user_account.search. On success Users is a list, empty when
// nothing matches; on failure it is absent and Error is set.
type UserAccountSearchResponse struct {
	Success bool `json:"success"`
	// Users is omitted only when nil, so an empty result is sent as [].
	Users []UserAccountMatch `json:"users,omitzero"`
	Error string             `json:"error,omitempty"`
}

// UserAccountMatch is one account found by the account search.
type UserAccountMatch struct {
	// Username is the LF username.
	Username string `json:"username"`
	// Name is the name on the account's sign-in record. It is omitted when
	// empty.
	Name string `json:"name,omitempty"`
}
