// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package mock

import (
	"context"
	stderrors "errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/converters"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	jwtpkg "github.com/linuxfoundation/lfx-v2-auth-service/pkg/jwt"
	"github.com/stretchr/testify/require"
)

// TestUserReaderWriter_MetadataLookup_ScopeGatedRejected verifies that the mock,
// which cannot verify tokens, never authorizes a write (scope-gated) lookup.
func TestUserReaderWriter_MetadataLookup_ScopeGatedRejected(t *testing.T) {
	ctx := context.Background()
	writer := &userWriter{}
	unverifiedJWT := createTestJWT(t, "auth0|123456789")

	for name, input := range map[string]string{
		"unverified JWT": unverifiedJWT,
		"bare sub":       "auth0|123456789",
		"username":       "john.doe",
	} {
		t.Run(name, func(t *testing.T) {
			user, err := writer.MetadataLookup(ctx, input, constants.UserUpdateIdentityRequiredScope)
			if user != nil {
				t.Errorf("MetadataLookup() returned user %+v, expected nil", user)
			}
			var unauthorized errors.Unauthorized
			if !stderrors.As(err, &unauthorized) {
				t.Errorf("MetadataLookup() error = %v, expected Unauthorized", err)
			}
		})
	}

	t.Run("read lookup without scopes still resolves the JWT sub", func(t *testing.T) {
		user, err := writer.MetadataLookup(ctx, unverifiedJWT)
		if err != nil {
			t.Fatalf("MetadataLookup() unexpected error: %v", err)
		}
		if user.UserID != "auth0|123456789" {
			t.Errorf("MetadataLookup() UserID = %q, expected %q", user.UserID, "auth0|123456789")
		}
		if user.Token != "" {
			t.Errorf("MetadataLookup() Token = %q, expected empty", user.Token)
		}
	})
}

// TestUserReaderWriter_MetadataLookup_PrincipalVerified verifies that the mock
// treats only a parsed JWT as the caller, never a bare sub or username.
func TestUserReaderWriter_MetadataLookup_PrincipalVerified(t *testing.T) {
	ctx := context.Background()
	writer := &userWriter{}

	for _, tc := range []struct {
		input string
		want  bool
	}{
		{createTestJWT(t, "auth0|123456789"), true},
		{"auth0|123456789", false},
		{"john.doe", false},
		{"first.middle.last", false},
	} {
		user, err := writer.MetadataLookup(ctx, tc.input)
		require.NoError(t, err)
		require.Equal(t, tc.want, user.PrincipalVerified, tc.input)
	}
}

// TestUserReaderWriter_MetadataLookup tests the MetadataLookup method for Mock implementation
func TestUserReaderWriter_MetadataLookup(t *testing.T) {
	ctx := context.Background()
	writer := &userWriter{}

	tests := []struct {
		name                 string
		input                string
		expectedSub          string
		expectedUserID       string
		expectedUsername     string
		expectedPrimaryEmail string
		expectError          bool
		errorMessage         string
	}{
		// JWT test cases
		{
			name:                 "JWT token with auth0 sub",
			input:                createTestJWT(t, "auth0|123456789"),
			expectedSub:          "auth0|123456789",
			expectedUserID:       "auth0|123456789",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "JWT token with google oauth sub",
			input:                createTestJWT(t, "google-oauth2|987654321"),
			expectedSub:          "google-oauth2|987654321",
			expectedUserID:       "google-oauth2|987654321",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "JWT token with github sub",
			input:                createTestJWT(t, "github|456789123"),
			expectedSub:          "github|456789123",
			expectedUserID:       "github|456789123",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "invalid JWT token",
			input:                "eyJinvalid.jwt.token",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "eyJinvalid.jwt.token",
			expectedPrimaryEmail: "",
			expectError:          false, // Should fall back to username lookup
		},
		{
			name:                 "username with two dots is not treated as a JWT",
			input:                "first.middle.last",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "first.middle.last",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		// Regular test cases
		{
			name:                 "canonical lookup with pipe separator - auth0 format",
			input:                "auth0|123456789",
			expectedSub:          "auth0|123456789",
			expectedUserID:       "auth0|123456789",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "canonical lookup with google oauth format",
			input:                "google-oauth2|987654321",
			expectedSub:          "google-oauth2|987654321",
			expectedUserID:       "google-oauth2|987654321",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "canonical lookup with github oauth format",
			input:                "github|456789123",
			expectedSub:          "github|456789123",
			expectedUserID:       "github|456789123",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "canonical lookup with saml enterprise format",
			input:                "samlp|enterprise|user123",
			expectedSub:          "samlp|enterprise|user123",
			expectedUserID:       "samlp|enterprise|user123",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "canonical lookup with linkedin oauth format",
			input:                "linkedin|789123456",
			expectedSub:          "linkedin|789123456",
			expectedUserID:       "linkedin|789123456",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "canonical lookup with custom provider format",
			input:                "custom-provider|user-id-12345",
			expectedSub:          "custom-provider|user-id-12345",
			expectedUserID:       "custom-provider|user-id-12345",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "search lookup with email format",
			input:                "john.doe@example.com",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "john.doe@example.com",
			expectError:          false,
		},
		{
			name:                 "search lookup with email format - complex domain",
			input:                "jane.smith@company.co.uk",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "jane.smith@company.co.uk",
			expectError:          false,
		},
		{
			name:                 "search lookup with email format - subdomain",
			input:                "developer@mail.example.org",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "developer@mail.example.org",
			expectError:          false,
		},
		{
			name:                 "search lookup with username - no email format",
			input:                "john.doe",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "john.doe",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "search lookup with username containing numbers",
			input:                "developer123",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "developer123",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "search lookup with username containing special chars",
			input:                "jane_smith-dev",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "jane_smith-dev",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "search lookup with simple username",
			input:                "testuser",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "testuser",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "empty input",
			input:                "",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          true,
			errorMessage:         "input is required",
		},
		{
			name:                 "whitespace only input",
			input:                "   ",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          true,
			errorMessage:         "input is required",
		},
		{
			name:                 "input with leading/trailing whitespace - canonical",
			input:                "  auth0|123456789  ",
			expectedSub:          "auth0|123456789",
			expectedUserID:       "auth0|123456789",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "input with leading/trailing whitespace - email",
			input:                "  john.doe@example.com  ",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "",
			expectedPrimaryEmail: "john.doe@example.com",
			expectError:          false,
		},
		{
			name:                 "input with leading/trailing whitespace - username",
			input:                "  john.doe  ",
			expectedSub:          "",
			expectedUserID:       "",
			expectedUsername:     "john.doe",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "edge case - single pipe character",
			input:                "|",
			expectedSub:          "|",
			expectedUserID:       "|",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "edge case - pipe at end",
			input:                "provider|",
			expectedSub:          "provider|",
			expectedUserID:       "provider|",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "edge case - pipe at beginning",
			input:                "|userid",
			expectedSub:          "|userid",
			expectedUserID:       "|userid",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "edge case - multiple pipes",
			input:                "provider|connection|userid",
			expectedSub:          "provider|connection|userid",
			expectedUserID:       "provider|connection|userid",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
		{
			name:                 "edge case - email with pipe (should be canonical)",
			input:                "user@domain.com|provider",
			expectedSub:          "user@domain.com|provider",
			expectedUserID:       "user@domain.com|provider",
			expectedUsername:     "",
			expectedPrimaryEmail: "",
			expectError:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, err := writer.MetadataLookup(ctx, tt.input)

			// Check error expectation
			if tt.expectError {
				if err == nil {
					t.Errorf("MetadataLookup() expected error but got none")
					return
				}
				if tt.errorMessage != "" && err.Error() != tt.errorMessage {
					t.Errorf("MetadataLookup() error = %q, expected %q", err.Error(), tt.errorMessage)
				}
				return
			}

			// Check no error when not expected
			if err != nil {
				t.Errorf("MetadataLookup() unexpected error: %v", err)
				return
			}

			// Check user is not nil
			if user == nil {
				t.Errorf("MetadataLookup() returned nil user")
				return
			}

			// Check user fields are set correctly
			if user.Sub != tt.expectedSub {
				t.Errorf("MetadataLookup() Sub = %q, expected %q", user.Sub, tt.expectedSub)
			}

			if user.UserID != tt.expectedUserID {
				t.Errorf("MetadataLookup() UserID = %q, expected %q", user.UserID, tt.expectedUserID)
			}

			if user.Username != tt.expectedUsername {
				t.Errorf("MetadataLookup() Username = %q, expected %q", user.Username, tt.expectedUsername)
			}

			if user.PrimaryEmail != tt.expectedPrimaryEmail {
				t.Errorf("MetadataLookup() PrimaryEmail = %q, expected %q", user.PrimaryEmail, tt.expectedPrimaryEmail)
			}
		})
	}
}

// createTestJWT creates a test JWT token with the given sub claim
func createTestJWT(t *testing.T, sub string) string {
	t.Helper()

	// Create a new token with the sub claim
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": sub,
		"iss": "test-issuer",
		"aud": "test-audience",
		"exp": 9999999999, // Far future expiration
		"iat": 1000000000, // Past issued at
	})

	// Sign the token with a test secret (for mock purposes)
	tokenString, err := token.SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("Failed to create test JWT: %v", err)
	}

	return tokenString
}

// TestEmailLinkingFlow tests the complete email linking flow
func TestEmailLinkingFlow(t *testing.T) {
	ctx := context.Background()

	// Create a mock user reader writer with test user
	writer := NewUserReaderWriter(ctx)

	// Test Step 1: Send verification email
	testEmail := "new-email@example.com"
	err := writer.SendVerificationAlternateEmail(ctx, testEmail)
	if err != nil {
		t.Fatalf("SendVerificationAlternateEmail() error = %v", err)
	}

	// Get the generated OTP from logs (in a real test, we'd need to access it)
	// For now, we'll use reflection to get the OTP from the writer
	uw, ok := writer.(*userWriter)
	if !ok {
		t.Fatal("Failed to cast to userWriter")
	}

	uw.otpMutex.RLock()
	normalizedEmail := "new-email@example.com"
	entry, exists := uw.otps[normalizedEmail]
	uw.otpMutex.RUnlock()

	if !exists {
		t.Fatal("OTP not found in storage")
	}

	otp := entry.otp
	if len(otp) != 6 {
		t.Errorf("OTP length = %d, expected 6", len(otp))
	}

	// Test Step 2: Verify email with OTP
	emailModel := &model.Email{
		Email: testEmail,
		OTP:   otp,
	}

	authResponse, err := writer.VerifyAlternateEmail(ctx, emailModel)
	if err != nil {
		t.Fatalf("VerifyAlternateEmail() error = %v", err)
	}

	if authResponse == nil {
		t.Fatal("VerifyAlternateEmail() returned nil response")
	}

	if authResponse.IDToken == "" {
		t.Error("VerifyAlternateEmail() IDToken is empty")
	}

	if authResponse.TokenType != "Bearer" {
		t.Errorf("VerifyAlternateEmail() TokenType = %q, expected \"Bearer\"", authResponse.TokenType)
	}

	if authResponse.ExpiresIn != 3600 {
		t.Errorf("VerifyAlternateEmail() ExpiresIn = %d, expected 3600", authResponse.ExpiresIn)
	}

	// Test Step 3: Link identity to user
	// Use a user from the YAML file
	linkRequest := &model.LinkIdentity{}
	linkRequest.User.UserID = "auth0|zephyr001" // This exists in users.yaml
	linkRequest.LinkWith.IdentityToken = authResponse.IDToken

	err = writer.LinkIdentity(ctx, linkRequest)
	if err != nil {
		t.Fatalf("LinkIdentity() error = %v (user_id: %s, token exists: %t)",
			err, linkRequest.User.UserID, linkRequest.LinkWith.IdentityToken != "")
	}

	// Verify the email was added to user's alternate emails
	user := &model.User{UserID: "auth0|zephyr001"}
	updatedUser, err := writer.GetUser(ctx, user)
	if err != nil {
		t.Fatalf("GetUser() error = %v", err)
	}

	found := false
	for _, altEmail := range updatedUser.AlternateEmails {
		if altEmail.Email == testEmail && altEmail.Verified {
			found = true
			break
		}
	}

	if !found {
		t.Error("Linked email not found in user's alternate emails")
	}
}

// TestSendVerificationAlternateEmail tests the SendVerificationAlternateEmail method
func TestSendVerificationAlternateEmail(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name        string
		email       string
		expectError bool
		errorMsg    string
	}{
		{
			name:        "valid email",
			email:       "test@example.com",
			expectError: false,
		},
		{
			name:        "valid email with subdomain",
			email:       "user@mail.example.com",
			expectError: false,
		},
		{
			name:        "invalid email format",
			email:       "not-an-email",
			expectError: true,
			errorMsg:    "invalid email format",
		},
		{
			name:        "empty email",
			email:       "",
			expectError: true,
			errorMsg:    "invalid email format",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writer := NewUserReaderWriter(ctx)
			err := writer.SendVerificationAlternateEmail(ctx, tt.email)

			if tt.expectError {
				if err == nil {
					t.Error("SendVerificationAlternateEmail() expected error but got none")
					return
				}
				if tt.errorMsg != "" && err.Error() != tt.errorMsg {
					t.Errorf("SendVerificationAlternateEmail() error = %q, expected %q", err.Error(), tt.errorMsg)
				}
			} else if err != nil {
				t.Errorf("SendVerificationAlternateEmail() unexpected error: %v", err)
			}
		})
	}

	for _, state := range []string{"unlinked", "primary", "alternate"} {
		t.Run(state+" receives stored code", func(t *testing.T) {
			writer := &userWriter{users: map[string]*model.User{}, otps: map[string]*otpEntry{}}
			if state != "unlinked" {
				user := &model.User{UserID: "holder", PrimaryEmail: "other@example.com"}
				if state == "primary" {
					user.PrimaryEmail = "TARGET@example.com"
				} else {
					user.AlternateEmails = []model.Email{{Email: "TARGET@example.com", Verified: true}}
				}
				writer.users[user.UserID] = user
			}
			before := time.Now()
			require.NoError(t, writer.SendVerificationAlternateEmail(ctx, "Target@Example.com"))
			after := time.Now()
			entry := writer.otps["target@example.com"]
			require.NotNil(t, entry)
			require.Regexp(t, `^\d{6}$`, entry.otp)
			require.False(t, entry.expiresAt.Before(before.Add(5*time.Minute)), "expiresAt earlier than send time + 5m")
			require.False(t, entry.expiresAt.After(after.Add(5*time.Minute)), "expiresAt later than return time + 5m")
		})
	}
}

// TestVerifyAlternateEmail tests the VerifyAlternateEmail method
func TestVerifyAlternateEmail(t *testing.T) {
	ctx := context.Background()

	t.Run("successful verification", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)
		testEmail := "verify@example.com"

		// First send verification
		err := writer.SendVerificationAlternateEmail(ctx, testEmail)
		if err != nil {
			t.Fatalf("SendVerificationAlternateEmail() error = %v", err)
		}

		// Get the OTP
		uw := writer.(*userWriter)
		uw.otpMutex.RLock()
		entry := uw.otps[testEmail]
		uw.otpMutex.RUnlock()

		// Verify with correct OTP
		emailModel := &model.Email{
			Email: testEmail,
			OTP:   entry.otp,
		}

		authResponse, err := writer.VerifyAlternateEmail(ctx, emailModel)
		if err != nil {
			t.Fatalf("VerifyAlternateEmail() error = %v", err)
		}

		if authResponse == nil || authResponse.IDToken == "" {
			t.Error("VerifyAlternateEmail() returned invalid response")
		}
	})

	t.Run("invalid OTP", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)
		testEmail := "invalid-otp@example.com"

		// First send verification
		err := writer.SendVerificationAlternateEmail(ctx, testEmail)
		if err != nil {
			t.Fatalf("SendVerificationAlternateEmail() error = %v", err)
		}

		wrongOTP := "000000"
		if writer.(*userWriter).otps[testEmail].otp == wrongOTP {
			wrongOTP = "111111"
		}

		// Verify with wrong OTP
		emailModel := &model.Email{
			Email: testEmail,
			OTP:   wrongOTP,
		}

		_, err = writer.VerifyAlternateEmail(ctx, emailModel)
		if err == nil {
			t.Error("VerifyAlternateEmail() expected error for invalid OTP but got none")
		}
	})

	t.Run("OTP not found", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)

		emailModel := &model.Email{
			Email: "nonexistent@example.com",
			OTP:   "123456",
		}

		_, err := writer.VerifyAlternateEmail(ctx, emailModel)
		if err == nil {
			t.Error("VerifyAlternateEmail() expected error for nonexistent OTP but got none")
		}
	})

	for _, state := range []string{"unlinked", "primary", "alternate", "unverified alternate"} {
		for _, codeState := range []string{"wrong", "missing", "expired", "empty", "valid"} {
			t.Run(state+"/"+codeState, func(t *testing.T) {
				const address = "target@example.com"
				writer := &userWriter{users: map[string]*model.User{}, otps: map[string]*otpEntry{}}
				if state != "unlinked" {
					user := &model.User{UserID: "holder", PrimaryEmail: "other@example.com"}
					if state == "primary" {
						user.PrimaryEmail = "TARGET@example.com"
					} else {
						user.AlternateEmails = []model.Email{{Email: "TARGET@example.com", Verified: state != "unverified alternate"}}
					}
					writer.users[user.UserID] = user
				}
				entry := &otpEntry{otp: "123456", expiresAt: time.Now().Add(time.Minute)}
				if codeState != "missing" {
					writer.otps[address] = entry
				}
				submitted, wantError := entry.otp, ""
				switch codeState {
				case "wrong":
					submitted, wantError = "654321", "invalid OTP"
				case "missing":
					wantError = "OTP not found or expired"
				case "expired":
					entry.expiresAt = time.Now().Add(-time.Minute)
					wantError = "OTP expired"
				case "empty":
					submitted, wantError = "", "email and OTP are required"
				case "valid":
					if state != "unlinked" && state != "unverified alternate" {
						wantError = "alternate email already linked"
					}
				}
				response, err := writer.VerifyAlternateEmail(ctx, &model.Email{Email: "Target@Example.com", OTP: submitted})
				if wantError == "" {
					require.NoError(t, err)
					require.NotEmpty(t, response.IDToken)
				} else {
					require.EqualError(t, err, wantError, "pre-proof failures must be identical across linked states")
					require.Nil(t, response, "no token may escape a failure")
				}
				_, stored := writer.otps[address]
				require.Equal(t, codeState == "wrong" || codeState == "empty", stored)
				if codeState == "valid" {
					response, err = writer.VerifyAlternateEmail(ctx, &model.Email{Email: address, OTP: submitted})
					require.EqualError(t, err, "OTP not found or expired", "valid code is consumed even on conflict")
					require.Nil(t, response)
				}
			})
		}
	}
}

// TestLinkIdentity tests the LinkIdentity method
func TestLinkIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("missing request", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)
		err := writer.LinkIdentity(ctx, nil)
		if err == nil {
			t.Error("LinkIdentity() expected error for nil request but got none")
		}
	})

	t.Run("missing user_id", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)
		request := &model.LinkIdentity{}
		request.LinkWith.IdentityToken = "some-token"

		err := writer.LinkIdentity(ctx, request)
		if err == nil {
			t.Error("LinkIdentity() expected error for missing user_id but got none")
		}
	})

	t.Run("missing identity_token", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)
		request := &model.LinkIdentity{}
		request.User.UserID = "test-user"

		err := writer.LinkIdentity(ctx, request)
		if err == nil {
			t.Error("LinkIdentity() expected error for missing identity_token but got none")
		}
	})

	t.Run("user not found", func(t *testing.T) {
		writer := NewUserReaderWriter(ctx)

		// Create a valid identity token
		jwtGen := jwtpkg.HMACIdentityTokenOptions("test@example.com", []byte("test-secret"))
		idToken, err := jwtpkg.Generate(jwtGen)
		if err != nil {
			t.Fatalf("Failed to generate test token: %v", err)
		}

		request := &model.LinkIdentity{}
		request.User.UserID = "nonexistent-user"
		request.LinkWith.IdentityToken = idToken

		err = writer.LinkIdentity(ctx, request)
		if err == nil {
			t.Error("LinkIdentity() expected error for nonexistent user but got none")
		}
	})
}

// TestUserWriter_SetPrimaryEmail locks the reference behavior the Auth0 adapter
// must mirror: the previous primary becomes a verified alternate, and the newly
// promoted email is removed from the alternates list.
func TestUserWriter_SetPrimaryEmail(t *testing.T) {
	ctx := context.Background()

	hasEmail := func(emails []model.Email, addr string) (model.Email, bool) {
		for _, e := range emails {
			if strings.EqualFold(e.Email, addr) {
				return e, true
			}
		}
		return model.Email{}, false
	}

	t.Run("old primary becomes a verified alternate; new primary removed from alternates", func(t *testing.T) {
		writer := &userWriter{users: map[string]*model.User{
			"auth0|u1": {
				UserID:       "auth0|u1",
				PrimaryEmail: "old@example.com",
				AlternateEmails: []model.Email{
					{Email: "new@example.com", Verified: true},
				},
			},
		}}

		err := writer.SetPrimaryEmail(ctx, "auth0|u1", "new@example.com")
		if err != nil {
			t.Fatalf("SetPrimaryEmail() unexpected error: %v", err)
		}

		u := writer.users["auth0|u1"]
		if u.PrimaryEmail != "new@example.com" {
			t.Errorf("PrimaryEmail = %q, want %q", u.PrimaryEmail, "new@example.com")
		}
		old, ok := hasEmail(u.AlternateEmails, "old@example.com")
		if !ok {
			t.Errorf("old primary not preserved as an alternate; alternates = %+v", u.AlternateEmails)
		} else if !old.Verified {
			t.Errorf("preserved old primary should be verified")
		}
		if _, ok := hasEmail(u.AlternateEmails, "new@example.com"); ok {
			t.Errorf("new primary should be removed from alternates; alternates = %+v", u.AlternateEmails)
		}
	})

	t.Run("old primary already an alternate is not duplicated", func(t *testing.T) {
		writer := &userWriter{users: map[string]*model.User{
			"auth0|u2": {
				UserID:       "auth0|u2",
				PrimaryEmail: "old@example.com",
				AlternateEmails: []model.Email{
					{Email: "old@example.com", Verified: true},
					{Email: "new@example.com", Verified: true},
				},
			},
		}}

		if err := writer.SetPrimaryEmail(ctx, "auth0|u2", "new@example.com"); err != nil {
			t.Fatalf("SetPrimaryEmail() unexpected error: %v", err)
		}

		u := writer.users["auth0|u2"]
		count := 0
		for _, e := range u.AlternateEmails {
			if strings.EqualFold(e.Email, "old@example.com") {
				count++
			}
		}
		if count != 1 {
			t.Errorf("old primary appears %d times in alternates, want 1; alternates = %+v", count, u.AlternateEmails)
		}
	})

	t.Run("unknown user returns not found", func(t *testing.T) {
		writer := &userWriter{users: map[string]*model.User{}}
		if err := writer.SetPrimaryEmail(ctx, "auth0|missing", "new@example.com"); err == nil {
			t.Error("SetPrimaryEmail() expected error for unknown user but got none")
		}
	})
}

// TestUserWriter_UpdateUser_Rejected verifies that the mock, which cannot
// verify tokens, refuses user updates and leaves the store untouched.
func TestUserWriter_UpdateUser_Rejected(t *testing.T) {
	ctx := context.Background()

	existing := &model.User{
		UserID:       "auth0|u1",
		UserMetadata: &model.UserMetadata{Name: converters.StringPtr("Jane Doe")},
	}
	writer := &userWriter{users: map[string]*model.User{"auth0|u1": existing}}

	updated, err := writer.UpdateUser(ctx, &model.User{
		Token:        "unverified-token",
		UserID:       "auth0|u1",
		UserMetadata: &model.UserMetadata{Name: converters.StringPtr("Mallory")},
	})
	if updated != nil {
		t.Errorf("UpdateUser() returned user %+v, expected nil", updated)
	}
	var unauthorized errors.Unauthorized
	if !stderrors.As(err, &unauthorized) {
		t.Errorf("UpdateUser() error = %v, expected Unauthorized", err)
	}
	if *writer.users["auth0|u1"].UserMetadata.Name != "Jane Doe" {
		t.Error("UpdateUser() must not modify the stored user")
	}
}

// accountReadMessage is a request on the account read subject.
type accountReadMessage struct{ data string }

func (m accountReadMessage) Subject() string      { return constants.UserAccountReadSubject }
func (m accountReadMessage) Data() []byte         { return []byte(m.data) }
func (m accountReadMessage) Respond([]byte) error { return nil }

// The mock records no block of sign-in after failed attempts, so its reader
// cannot be asked for one and its account read leaves sign_in_blocked out:
// an absent field is "not known", never "not blocked".
func TestUserAccountRead_NoSignInBlocked(t *testing.T) {
	ctx := context.Background()
	reader := NewUserReaderWriter(ctx)

	_, canSay := reader.(port.UserSignInBlockReader)
	require.False(t, canSay)

	handler := service.NewMessageHandlerOrchestrator(service.WithUserReaderForMessageHandler(reader))
	for _, body := range []string{`{"user_id":"auth0|zephyr001"}`, `{"username":"zephyr.stormwind"}`} {
		reply, err := handler.GetUserAccount(ctx, accountReadMessage{data: body})

		require.NoError(t, err)
		require.Contains(t, string(reply), `"success":true`)
		require.Contains(t, string(reply), `"username":"zephyr.stormwind"`)
		require.NotContains(t, string(reply), "sign_in_blocked")
	}
}
