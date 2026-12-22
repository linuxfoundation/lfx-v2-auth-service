// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package port

import "context"

// MessageHandler defines the behavior of the all domain handlers
type MessageHandler interface {
	UserHandler
	ImpersonationMessageHandler
	UserMergeHandler
}

// UserMergeHandler defines the behavior of the merge notification handler.
type UserMergeHandler interface {
	NotifyUserMerge(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UserMergeNotifier records that one account is being merged into another.
type UserMergeNotifier interface {
	MarkMerge(ctx context.Context, from, into string) error
}

// UserHandler defines the behavior of the user domain handlers
type UserHandler interface {
	UserWriteHandler
	UserReaderHandler
	UserLookupHandler
	UserLinkHandler
	PasswordManagementHandler
	AliasMessageHandler
}

// AliasMessageHandler defines the behavior of the alias management domain handlers.
type AliasMessageHandler interface {
	AddAlias(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UserReadHandler defines the behavior of the user read/lookup domain handlers
type UserReaderHandler interface {
	GetUserMetadata(ctx context.Context, msg TransportMessenger) ([]byte, error)
	GetUserEmails(ctx context.Context, msg TransportMessenger) ([]byte, error)
	ListIdentities(ctx context.Context, msg TransportMessenger) ([]byte, error)
	SearchUsers(ctx context.Context, msg TransportMessenger) ([]byte, error)
	// GetUserAccount and SearchUserAccounts serve trusted internal services:
	// they verify no token, so the calling service authorizes the person.
	GetUserAccount(ctx context.Context, msg TransportMessenger) ([]byte, error)
	SearchUserAccounts(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UserLookupHandler defines the behavior of the user lookup domain handlers
type UserLookupHandler interface {
	EmailToUsername(ctx context.Context, msg TransportMessenger) ([]byte, error)
	EmailToSub(ctx context.Context, msg TransportMessenger) ([]byte, error)
	UsernameToSub(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UserWriteHandler defines the behavior of the user write domain handlers
type UserWriteHandler interface {
	UpdateUser(ctx context.Context, msg TransportMessenger) ([]byte, error)
	SetPrimaryEmail(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UserLinkHandler defines the behavior of the user link/alternate email domain handlers
type UserLinkHandler interface {
	EmailLinkingHandler
	IdentityLinkingHandler
	// it will handle social account linking, etc
}

// IdentityLinkingHandler defines the behavior of the identity linking domain handlers
type IdentityLinkingHandler interface {
	LinkIdentity(ctx context.Context, msg TransportMessenger) ([]byte, error)
	UnlinkIdentity(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// EmailLinkingHandler defines the behavior of the email linking domain handlers
type EmailLinkingHandler interface {
	StartEmailLinking(ctx context.Context, msg TransportMessenger) ([]byte, error)
	VerifyEmailLinking(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// PasswordManagementHandler defines the behavior of the password management domain handlers
type PasswordManagementHandler interface {
	ChangePassword(ctx context.Context, msg TransportMessenger) ([]byte, error)
	SendResetPasswordLink(ctx context.Context, msg TransportMessenger) ([]byte, error)
}

// UsernameResolver resolves a username to the subject of its account from the
// user replica. The username of a merged-away account resolves to the account it
// was merged into. It reports false when the replica holds neither.
type UsernameResolver interface {
	SubByUsername(ctx context.Context, username string) (string, bool, error)
}
