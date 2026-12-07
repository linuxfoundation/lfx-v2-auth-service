// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package constants

const (
	// AuthServiceQueue is the queue for the auth service.
	// The queue is of the form: lfx.auth-service.queue
	AuthServiceQueue = "lfx.auth-service.queue"
)

const (

	// Lookup subjects

	// UserEmailToUserSubject is the subject for the user email to username event.
	// The subject is of the form: lfx.auth-service.email_to_username
	UserEmailToUserSubject = "lfx.auth-service.email_to_username"

	// UserEmailToSubSubject is the subject for the user email to sub event.
	// The subject is of the form: lfx.auth-service.email_to_sub
	UserEmailToSubSubject = "lfx.auth-service.email_to_sub"

	// UserUsernameToSubSubject is the subject for the username to sub event.
	// The subject is of the form: lfx.auth-service.username_to_sub
	UserUsernameToSubSubject = "lfx.auth-service.username_to_sub"
)

const (

	// Domain event subjects (fire-and-forget, not request/reply)

	// UserProfileUpdatedSubject is published after a successful user_metadata update.
	// Consumers use this to sync profile changes to other systems (e.g. v1 platform DB).
	UserProfileUpdatedSubject = "lfx.user_profile.updated"

	// UserEmailVerifiedSubject is published once per user, when the Auth0 events
	// stream first shows that user with a verified primary email.
	// Consumers use it to reconcile data keyed by email (e.g. role entries added
	// before the person had an account) onto the new account.
	UserEmailVerifiedSubject = "lfx.auth-service.user_email_verified"
)

const (

	// User read/write subjects

	// UserMetadataUpdateSubject is the subject for the user metadata update event.
	// The subject is of the form: lfx.auth-service.user_metadata.update
	UserMetadataUpdateSubject = "lfx.auth-service.user_metadata.update"

	// UserMetadataReadSubject is the subject for the user metadata read event.
	// The subject is of the form: lfx.auth-service.user_metadata.read
	UserMetadataReadSubject = "lfx.auth-service.user_metadata.read"

	// UserEmailReadSubject is the subject for the user email read event.
	// The subject is of the form: lfx.auth-service.user_emails.read
	UserEmailReadSubject = "lfx.auth-service.user_emails.read"

	// UserEmailSetPrimarySubject is the subject for setting a user's primary email.
	// The subject is of the form: lfx.auth-service.user_emails.set_primary
	UserEmailSetPrimarySubject = "lfx.auth-service.user_emails.set_primary"

	// UserAddAliasSubject is the subject for claiming an alias (e.g. `@linux.com`)
	// as a system-managed Auth0 linked identity. The target domain is supplied
	// in the request and must be present in ALLOWED_ALIAS_DOMAINS.
	// The subject is of the form: lfx.auth-service.add_alias
	UserAddAliasSubject = "lfx.auth-service.add_alias"

	// UserMergeNotifySubject is the subject the merge processor calls to tell
	// the service that one account is being merged into another.
	// The subject is of the form: lfx.auth-service.user_merge.notify
	UserMergeNotifySubject = "lfx.auth-service.user_merge.notify"

	// UserSearchSubject is the subject for searching users by LFID, email or name.
	// The caller must present an access token carrying the can_impersonate claim.
	// The subject is of the form: lfx.auth-service.user.search
	UserSearchSubject = "lfx.auth-service.user.search"

	// UserAccountReadSubject is the subject for reading one account by its user
	// ID or LF username: the username, the display name, the emails, the linked
	// logins, the administrator block and the block of sign-in after failed
	// attempts. It is for trusted internal services:
	// no token is verified, so the calling service authorizes the person.
	// The request and reply types are in pkg/api.
	// The subject is of the form: lfx.auth-service.user_account.read
	UserAccountReadSubject = "lfx.auth-service.user_account.read"

	// UserAccountSearchSubject is the subject for finding accounts by name, by
	// the start of an LF username or by email address. It is for trusted
	// internal services: no token is verified, so the calling service
	// authorizes the person.
	// The request and reply types are in pkg/api.
	// The subject is of the form: lfx.auth-service.user_account.search
	UserAccountSearchSubject = "lfx.auth-service.user_account.search"
)

const (

	// Impersonation subjects

	// ImpersonationTokenExchangeSubject is the subject for the impersonation token exchange.
	// The subject is of the form: lfx.auth-service.impersonation.token_exchange
	ImpersonationTokenExchangeSubject = "lfx.auth-service.impersonation.token_exchange"
)

const (

	// Email and Identity linking subjects

	// EmailLinkingSendVerificationSubject is the subject for the email linking start event.
	// The subject is of the form: lfx.auth-service.email_linking.send_verification
	EmailLinkingSendVerificationSubject = "lfx.auth-service.email_linking.send_verification"

	// EmailLinkingVerifySubject is the subject for the email linking verify event.
	// The subject is of the form: lfx.auth-service.email_linking.verify
	EmailLinkingVerifySubject = "lfx.auth-service.email_linking.verify"

	// UserIdentityLinkSubject is the subject for the user identity linking event.
	// The subject is of the form: lfx.auth-service.user_identity.link
	UserIdentityLinkSubject = "lfx.auth-service.user_identity.link"

	// UserIdentityUnlinkSubject is the subject for the user identity unlinking event.
	// The subject is of the form: lfx.auth-service.user_identity.unlink
	UserIdentityUnlinkSubject = "lfx.auth-service.user_identity.unlink"

	// UserIdentityListSubject is the subject for listing user identities.
	// The subject is of the form: lfx.auth-service.user_identity.list
	UserIdentityListSubject = "lfx.auth-service.user_identity.list"
)

const (

	// Password management subjects

	// PasswordUpdateSubject is the subject for updating a user's password.
	// The subject is of the form: lfx.auth-service.password.update
	PasswordUpdateSubject = "lfx.auth-service.password.update"

	// PasswordResetLinkSubject is the subject for sending a password reset link.
	// The subject is of the form: lfx.auth-service.password.reset_link
	PasswordResetLinkSubject = "lfx.auth-service.password.reset_link"
)
