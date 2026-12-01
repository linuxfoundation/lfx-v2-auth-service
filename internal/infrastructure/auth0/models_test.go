// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"encoding/json"
	"testing"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/converters"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuth0User_ToUser verifies conversion of Auth0 users and linked identities,
// preserving connection names, provider identifiers, and profile metadata.
func TestAuth0User_ToUser(t *testing.T) {
	tests := []struct {
		name      string
		auth0User Auth0User
		validate  func(t *testing.T, user *model.User)
	}{
		{
			name: "full user with identity and profileData",
			auth0User: Auth0User{
				UserID:        "auth0|abc123",
				Username:      "johndoe",
				Email:         "john@example.com",
				EmailVerified: true,
				Identities: []Auth0Identity{
					{
						Connection: "google-oauth2",
						UserID:     "google-id-456",
						Provider:   "google-oauth2",
						IsSocial:   true,
						ProfileData: &Auth0ProfileData{
							Email:         "john@gmail.com",
							EmailVerified: true,
						},
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				assert.Equal(t, "auth0|abc123", user.UserID)
				assert.Equal(t, "johndoe", user.Username)
				assert.Equal(t, "john@example.com", user.PrimaryEmail)

				require.Len(t, user.Identities, 1)
				id := user.Identities[0]
				assert.Equal(t, "google-oauth2", id.Provider)
				assert.Equal(t, "google-id-456", id.IdentityID)
				assert.True(t, id.IsSocial)
				assert.Equal(t, "john@gmail.com", id.Email)
				assert.True(t, id.EmailVerified)
			},
		},
		{
			name: "identity with nil ProfileData",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Identities: []Auth0Identity{
					{
						Provider:    "github",
						UserID:      "gh-789",
						IsSocial:    true,
						ProfileData: nil,
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 1)
				id := user.Identities[0]
				assert.Equal(t, "github", id.Provider)
				assert.Equal(t, "gh-789", id.IdentityID)
				assert.True(t, id.IsSocial)
				assert.Empty(t, id.Email)
				assert.False(t, id.EmailVerified)
			},
		},
		{
			name: "generic oauth2 identity keeps connection name",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Identities: []Auth0Identity{
					{
						Connection: "gitlab",
						Provider:   "oauth2",
						UserID:     "gitlab|789",
						IsSocial:   true,
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 1)
				id := user.Identities[0]
				assert.Equal(t, "oauth2", id.Provider)
				assert.Equal(t, "gitlab", id.Connection)
				assert.Equal(t, "gitlab|789", id.IdentityID)
				assert.True(t, id.IsSocial)
			},
		},
		{
			name: "numeric UserID is converted to string",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Identities: []Auth0Identity{
					{
						Provider: "github",
						UserID:   float64(5818912),
						IsSocial: true,
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 1)
				assert.Equal(t, "5818912", user.Identities[0].IdentityID)
			},
		},
		{
			name: "multiple identities are all converted",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Identities: []Auth0Identity{
					{
						Provider: "google-oauth2",
						UserID:   "g-111",
						IsSocial: true,
						ProfileData: &Auth0ProfileData{
							Email:         "user@gmail.com",
							EmailVerified: true,
						},
					},
					{
						Provider: "github",
						UserID:   "gh-222",
						IsSocial: true,
						ProfileData: &Auth0ProfileData{
							Email:         "user@github.com",
							EmailVerified: false,
							Nickname:      "octocat",
							Name:          "Octo Cat",
						},
					},
					{
						Provider:    "auth0",
						UserID:      "auth0-333",
						IsSocial:    false,
						ProfileData: nil,
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 3)

				assert.Equal(t, "google-oauth2", user.Identities[0].Provider)
				assert.Equal(t, "g-111", user.Identities[0].IdentityID)
				assert.True(t, user.Identities[0].EmailVerified)

				assert.Equal(t, "github", user.Identities[1].Provider)
				assert.Equal(t, "gh-222", user.Identities[1].IdentityID)
				assert.False(t, user.Identities[1].EmailVerified)
				assert.Equal(t, "octocat", user.Identities[1].Nickname)
				assert.Equal(t, "Octo Cat", user.Identities[1].Name)

				assert.Equal(t, "auth0", user.Identities[2].Provider)
				assert.Equal(t, "auth0-333", user.Identities[2].IdentityID)
				assert.Empty(t, user.Identities[2].Email)
			},
		},
		{
			name: "identity with nickname but no email",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Identities: []Auth0Identity{
					{
						Provider: "github",
						UserID:   "gh-999",
						IsSocial: true,
						ProfileData: &Auth0ProfileData{
							Nickname: "devuser",
							Name:     "Dev User",
						},
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 1)
				id := user.Identities[0]
				assert.Equal(t, "github", id.Provider)
				assert.Equal(t, "gh-999", id.IdentityID)
				assert.Empty(t, id.Email)
				assert.Equal(t, "devuser", id.Nickname)
				assert.Equal(t, "Dev User", id.Name)
			},
		},
		{
			name: "empty identities slice",
			auth0User: Auth0User{
				UserID:     "auth0|abc123",
				Identities: []Auth0Identity{},
			},
			validate: func(t *testing.T, user *model.User) {
				assert.Nil(t, user.Identities)
			},
		},
		{
			name: "nil UserMetadata",
			auth0User: Auth0User{
				UserID:       "auth0|abc123",
				UserMetadata: nil,
			},
			validate: func(t *testing.T, user *model.User) {
				assert.Nil(t, user.UserMetadata)
			},
		},
		{
			name: "with UserMetadata",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				UserMetadata: &Auth0UserMetadata{
					Name:               converters.StringPtr("John Doe"),
					GivenName:          converters.StringPtr("John"),
					Organization:       converters.StringPtr("ACME Corp"),
					OrganizationDomain: converters.StringPtr("acme.com"),
					Country:            converters.StringPtr("US"),
					Bio:                converters.StringPtr("Engineer and maintainer"),
					Skills:             converters.StringPtr("Go, Python"),
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.UserMetadata)
				assert.Equal(t, converters.StringPtr("John Doe"), user.UserMetadata.Name)
				assert.Equal(t, converters.StringPtr("John"), user.UserMetadata.GivenName)
				assert.Equal(t, converters.StringPtr("ACME Corp"), user.UserMetadata.Organization)
				assert.Equal(t, converters.StringPtr("acme.com"), user.UserMetadata.OrganizationDomain)
				assert.Equal(t, converters.StringPtr("US"), user.UserMetadata.Country)
				assert.Equal(t, converters.StringPtr("Engineer and maintainer"), user.UserMetadata.Bio)
				assert.Equal(t, converters.StringPtr("Go, Python"), user.UserMetadata.Skills)
				assert.Nil(t, user.UserMetadata.FamilyName)
				assert.Nil(t, user.UserMetadata.Picture)
			},
		},
		{
			name: "both set, ldap_created_at earlier",
			auth0User: Auth0User{
				UserID:        "auth0|kdgaikwad97",
				CreatedAt:     "2025-12-07T22:39:03.768Z",
				LDAPCreatedAt: "2025-12-07T22:39:02Z",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2025-12-07T22:39:02Z", *user.CreatedAt)
			},
		},
		{
			name: "both set, created_at earlier",
			auth0User: Auth0User{
				UserID:        "auth0|abc123",
				CreatedAt:     "2020-01-01T00:00:00Z",
				LDAPCreatedAt: "2025-12-07T22:39:02Z",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2020-01-01T00:00:00Z", *user.CreatedAt)
			},
		},
		{
			name: "only created_at set",
			auth0User: Auth0User{
				UserID:    "auth0|abc123",
				CreatedAt: "2020-01-01T00:00:00Z",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2020-01-01T00:00:00Z", *user.CreatedAt)
			},
		},
		{
			name: "only ldap_created_at set",
			auth0User: Auth0User{
				UserID:        "auth0|abc123",
				LDAPCreatedAt: "2020-01-01T00:00:00Z",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2020-01-01T00:00:00Z", *user.CreatedAt)
			},
		},
		{
			name: "neither set",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
			},
			validate: func(t *testing.T, user *model.User) {
				assert.Nil(t, user.CreatedAt)
			},
		},
		{
			name: "created_at unparseable falls back to ldap_created_at",
			auth0User: Auth0User{
				UserID:        "auth0|abc123",
				CreatedAt:     "not-a-timestamp",
				LDAPCreatedAt: "2020-01-01T00:00:00Z",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2020-01-01T00:00:00Z", *user.CreatedAt)
			},
		},
		{
			name: "both unparseable yields nil",
			auth0User: Auth0User{
				UserID:        "auth0|abc123",
				CreatedAt:     "not-a-timestamp",
				LDAPCreatedAt: "also-not-a-timestamp",
			},
			validate: func(t *testing.T, user *model.User) {
				assert.Nil(t, user.CreatedAt)
			},
		},
		{
			name: "non-UTC offset is normalized to UTC",
			auth0User: Auth0User{
				UserID:    "auth0|abc123",
				CreatedAt: "2020-01-01T00:00:00-05:00",
			},
			validate: func(t *testing.T, user *model.User) {
				require.NotNil(t, user.CreatedAt)
				assert.Equal(t, "2020-01-01T05:00:00Z", *user.CreatedAt)
			},
		},
		{
			name: "Connection field is populated on identities",
			auth0User: Auth0User{
				UserID: "auth0|abc123",
				Email:  "primary@example.com",
				Identities: []Auth0Identity{
					{
						Connection:  "email",
						Provider:    "email",
						UserID:      "alt-id-1",
						ProfileData: &Auth0ProfileData{Email: "alt1@example.com", EmailVerified: true},
					},
					{
						Connection:  "google-oauth2",
						Provider:    "google-oauth2",
						UserID:      "g-111",
						IsSocial:    true,
						ProfileData: &Auth0ProfileData{Email: "social@example.com", EmailVerified: true},
					},
					{
						Connection: "Username-Password-Authentication",
						Provider:   "auth0",
						UserID:     "db-user",
					},
				},
			},
			validate: func(t *testing.T, user *model.User) {
				require.Len(t, user.Identities, 3)
				assert.Equal(t, "email", user.Identities[0].Connection)
				assert.Equal(t, "alt1@example.com", user.Identities[0].Email)
				assert.True(t, user.Identities[0].EmailVerified)
				assert.Equal(t, "google-oauth2", user.Identities[1].Connection)
				assert.Equal(t, "Username-Password-Authentication", user.Identities[2].Connection)
				assert.Nil(t, user.AlternateEmails)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := tt.auth0User.ToUser()
			require.NotNil(t, user)
			tt.validate(t, user)
		})
	}
}

// TestAuth0User_ToUser_CarriesBlockedAndNickname verifies that the root
// nickname and the administrator block reach the domain user, and that a
// record with no blocked field reads as not blocked rather than unknown.
func TestAuth0User_ToUser_CarriesBlockedAndNickname(t *testing.T) {
	var blockedUser Auth0User
	require.NoError(t, json.Unmarshal(
		[]byte(`{"user_id":"auth0|jdoe","nickname":"nick","blocked":true,"identities":[]}`), &blockedUser))

	user := blockedUser.ToUser()
	require.NotNil(t, user.Blocked)
	assert.True(t, *user.Blocked)
	assert.Equal(t, "nick", user.Nickname)

	var neverBlockedUser Auth0User
	require.NoError(t, json.Unmarshal(
		[]byte(`{"user_id":"auth0|jdoe","nickname":"nick","identities":[]}`), &neverBlockedUser))

	user = neverBlockedUser.ToUser()
	require.NotNil(t, user.Blocked)
	assert.False(t, *user.Blocked)
	assert.Equal(t, "nick", user.Nickname)
}
