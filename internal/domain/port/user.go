// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package port

import (
	"context"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
)

// UserReaderWriter defines the behavior of the user reader writer
type UserReaderWriter interface {
	UserReader
	UserWriter
	EmailHandler
	IdentityLinker
	PasswordHandler
	AliasManager
}

// UserReader defines the behavior of the user reader
type UserReader interface {
	GetUser(ctx context.Context, user *model.User) (*model.User, error)
	SearchUser(ctx context.Context, user *model.User, criteria string) (*model.User, error)
	MetadataLookup(ctx context.Context, input string, requiredScopes ...string) (*model.User, error)
}

// UserSearcher searches users on behalf of a caller that is allowed to
// impersonate. Implementations must authorize subjectToken before querying the
// identity provider.
type UserSearcher interface {
	SearchUsers(ctx context.Context, subjectToken, query string, limit int) ([]model.UserSearchResult, error)
}

// UserAccountReader reads users for the account read of trusted internal
// services. It is the read half of UserReader, so that a backend can serve the
// account read through a reader of its own.
type UserAccountReader interface {
	GetUser(ctx context.Context, user *model.User) (*model.User, error)
	SearchUser(ctx context.Context, user *model.User, criteria string) (*model.User, error)
}

// UserSignInBlockReader is the optional part of a UserAccountReader: a reader
// implements it when its identity provider blocks sign-in after failed
// attempts and can say so. The account read asks the reader that read the
// record, so a backend with no such state implements nothing.
type UserSignInBlockReader interface {
	// SignInBlocked reports whether the identity provider holds at least one
	// block of sign-in to the account of user after failed sign-in attempts.
	// It makes one request and returns nothing else of a block. Its error
	// holds nothing of the account or of a block: it may be logged.
	SignInBlocked(ctx context.Context, user *model.User) (bool, error)
}

// UserAccountSearcher searches accounts by name, by the start of a username or
// by email address, for trusted internal services. Unlike UserSearcher it
// authorizes no caller, and it never returns an email.
type UserAccountSearcher interface {
	// ValidateAccountQuery returns a Validation error for a query that
	// SearchAccounts would refuse, without calling the identity provider.
	ValidateAccountQuery(query string) error
	SearchAccounts(ctx context.Context, query string, limit int) ([]model.UserAccountMatch, error)
}

// UserWriter defines the behavior of the user writer
type UserWriter interface {
	UpdateUser(ctx context.Context, user *model.User) (*model.User, error)
	SetPrimaryEmail(ctx context.Context, userID string, email string) error
}

// IdentityLinker defines the behavior of the identity linker
type IdentityLinker interface {
	ValidateLinkRequest(ctx context.Context, request *model.LinkIdentity) error
	LinkIdentity(ctx context.Context, request *model.LinkIdentity) error
	UnlinkIdentity(ctx context.Context, request *model.UnlinkIdentity) error
}

// EmailHandler defines the behavior of the email handler
type EmailHandler interface {
	SendVerificationAlternateEmail(ctx context.Context, alternateEmail string) error
	VerifyAlternateEmail(ctx context.Context, email *model.Email) (*model.AuthResponse, error)
	// DiscardVerifiedEmailProfile removes the standalone profile a successful
	// VerifyAlternateEmail may have created, when the link is then refused.
	// Providers with no external profile return nil.
	DiscardVerifiedEmailProfile(ctx context.Context, authResponse *model.AuthResponse) error
}

// PasswordHandler defines the behavior of the password handler
type PasswordHandler interface {
	ChangePassword(ctx context.Context, user *model.User, currentPassword, newPassword string) error
	SendResetPasswordLink(ctx context.Context, user *model.User) error
}

// AliasManager defines the behavior for managing system-managed email aliases.
// It is kept separate from IdentityLinker because the link is server-initiated
// (M2M) and does not require a user-facing identity token.
type AliasManager interface {
	// AddSystemManagedEmail creates a stub passwordless user for email, links it
	// to primaryUserID, and marks it system_managed so it cannot be user-unlinked.
	// Returns the stub Auth0 user_id for audit purposes.
	AddSystemManagedEmail(ctx context.Context, primaryUserID, email string) (string, error)
}
