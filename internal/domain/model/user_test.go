// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/converters"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

func TestUser_Validate(t *testing.T) {
	tests := []struct {
		name    string
		user    *User
		wantErr bool
		errType string
	}{
		{
			name: "valid user with all required fields",
			user: &User{
				Token:        "valid-token",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name: converters.StringPtr("John Doe"),
				},
			},
			wantErr: false,
		},
		{
			name: "missing token",
			user: &User{
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name: converters.StringPtr("John Doe"),
				},
			},
			wantErr: true,
			errType: "validation",
		},
		{
			name: "empty token",
			user: &User{
				Token:        "",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name: converters.StringPtr("John Doe"),
				},
			},
			wantErr: true,
			errType: "validation",
		},
		{
			name: "token with only spaces",
			user: &User{
				Token:        "   ",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name: converters.StringPtr("John Doe"),
				},
			},
			wantErr: true,
			errType: "validation",
		},
		{
			name: "missing user_metadata",
			user: &User{
				Token:        "valid-token",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: nil,
			},
			wantErr: true,
			errType: "validation",
		},
		{
			name: "valid user with metadata",
			user: &User{
				Token:        "valid-token",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name:     converters.StringPtr("John Doe"),
					JobTitle: converters.StringPtr("Software Engineer"),
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.user.Validate()
			if tt.wantErr {
				if err == nil {
					t.Errorf("User.Validate() expected error, got nil")
					return
				}
				if tt.errType == "validation" {
					if _, ok := err.(errors.Validation); !ok {
						t.Errorf("User.Validate() expected Validation error, got %T", err)
					}
				}
			} else if err != nil {
				t.Errorf("User.Validate() unexpected error: %v", err)
			}
		})
	}
}

func TestUser_UserSanitize(t *testing.T) {
	tests := []struct {
		name     string
		user     *User
		expected *User
	}{
		{
			name: "sanitize basic user fields - no metadata",
			user: &User{
				Token:        "  token-with-spaces  ",
				Username:     "  username  ",
				UserID:       "  user-123  ",
				PrimaryEmail: "  user@example.com  ",
			},
			expected: &User{
				Token:        "token-with-spaces",
				Username:     "username",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
			},
		},
		{
			name: "sanitize user with metadata",
			user: &User{
				Token:        "  token  ",
				Username:     "  username  ",
				UserID:       "  user-123  ",
				PrimaryEmail: "  user@example.com  ",
				UserMetadata: &UserMetadata{
					Name:               converters.StringPtr("  John Doe  "),
					GivenName:          converters.StringPtr("  John  "),
					FamilyName:         converters.StringPtr("  Doe  "),
					JobTitle:           converters.StringPtr("  Software Engineer  "),
					Organization:       converters.StringPtr("  ACME Corp  "),
					OrganizationDomain: converters.StringPtr("  acme.com  "),
					Country:            converters.StringPtr("  USA  "),
					StateProvince:      converters.StringPtr("  California  "),
					City:               converters.StringPtr("  San Francisco  "),
					Address:            converters.StringPtr("  123 Main St  "),
					PostalCode:         converters.StringPtr("  94102  "),
					PhoneNumber:        converters.StringPtr("  +1-555-123-4567  "),
					TShirtSize:         converters.StringPtr("  M  "),
					Bio:                converters.StringPtr("  Passionate engineer  "),
					Skills:             converters.StringPtr("  Go,  Python , Python, kubernetes  "),
					Picture:            converters.StringPtr("  https://example.com/pic.jpg  "),
					Zoneinfo:           converters.StringPtr("  America/Los_Angeles  "),
				},
			},
			expected: &User{
				Token:        "token",
				Username:     "username",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name:               converters.StringPtr("John Doe"),
					GivenName:          converters.StringPtr("John"),
					FamilyName:         converters.StringPtr("Doe"),
					JobTitle:           converters.StringPtr("Software Engineer"),
					Organization:       converters.StringPtr("ACME Corp"),
					OrganizationDomain: converters.StringPtr("acme.com"),
					Country:            converters.StringPtr("USA"),
					StateProvince:      converters.StringPtr("California"),
					City:               converters.StringPtr("San Francisco"),
					Address:            converters.StringPtr("123 Main St"),
					PostalCode:         converters.StringPtr("94102"),
					PhoneNumber:        converters.StringPtr("+1-555-123-4567"),
					TShirtSize:         converters.StringPtr("M"),
					Bio:                converters.StringPtr("Passionate engineer"),
					Skills:             converters.StringPtr("Go, Python, kubernetes"),
					Picture:            converters.StringPtr("https://example.com/pic.jpg"),
					Zoneinfo:           converters.StringPtr("America/Los_Angeles"),
				},
			},
		},
		{
			name: "sanitize user with nil metadata",
			user: &User{
				Token:        "  token  ",
				Username:     "  username  ",
				UserID:       "  user-123  ",
				PrimaryEmail: "  user@example.com  ",
				UserMetadata: nil,
			},
			expected: &User{
				Token:        "token",
				Username:     "username",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: nil,
			},
		},
		{
			name: "sanitize user with metadata containing nil fields",
			user: &User{
				Token:        "  token  ",
				Username:     "  username  ",
				UserID:       "  user-123  ",
				PrimaryEmail: "  user@example.com  ",
				UserMetadata: &UserMetadata{
					Name:               converters.StringPtr("  John Doe  "),
					GivenName:          nil,
					FamilyName:         converters.StringPtr("  Doe  "),
					JobTitle:           nil,
					Organization:       converters.StringPtr("  ACME Corp  "),
					OrganizationDomain: converters.StringPtr("  acme.com  "),
				},
			},
			expected: &User{
				Token:        "token",
				Username:     "username",
				UserID:       "user-123",
				PrimaryEmail: "user@example.com",
				UserMetadata: &UserMetadata{
					Name:               converters.StringPtr("John Doe"),
					GivenName:          nil,
					FamilyName:         converters.StringPtr("Doe"),
					JobTitle:           nil,
					Organization:       converters.StringPtr("ACME Corp"),
					OrganizationDomain: converters.StringPtr("acme.com"),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Make a copy to avoid modifying the original
			userCopy := *tt.user
			if tt.user.UserMetadata != nil {
				metadataCopy := *tt.user.UserMetadata
				userCopy.UserMetadata = &metadataCopy
			}

			userCopy.UserSanitize()

			// Check basic fields
			if userCopy.Token != tt.expected.Token {
				t.Errorf("Token = %q, want %q", userCopy.Token, tt.expected.Token)
			}
			if userCopy.Username != tt.expected.Username {
				t.Errorf("Username = %q, want %q", userCopy.Username, tt.expected.Username)
			}
			if userCopy.UserID != tt.expected.UserID {
				t.Errorf("UserID = %q, want %q", userCopy.UserID, tt.expected.UserID)
			}
			if userCopy.PrimaryEmail != tt.expected.PrimaryEmail {
				t.Errorf("PrimaryEmail = %q, want %q", userCopy.PrimaryEmail, tt.expected.PrimaryEmail)
			}

			// Check metadata
			if tt.expected.UserMetadata == nil {
				if userCopy.UserMetadata != nil {
					t.Errorf("UserMetadata = %v, want nil", userCopy.UserMetadata)
				}
				return
			}

			if userCopy.UserMetadata == nil {
				t.Errorf("UserMetadata = nil, want %v", tt.expected.UserMetadata)
				return
			}

			// Check metadata fields
			checkStringPtr := func(fieldName string, got, want *string) {
				if (got == nil) != (want == nil) {
					t.Errorf("%s pointer mismatch: got nil=%v, want nil=%v", fieldName, got == nil, want == nil)
					return
				}
				if got != nil && want != nil && *got != *want {
					t.Errorf("%s = %q, want %q", fieldName, *got, *want)
				}
			}

			checkStringPtr("Name", userCopy.UserMetadata.Name, tt.expected.UserMetadata.Name)
			checkStringPtr("GivenName", userCopy.UserMetadata.GivenName, tt.expected.UserMetadata.GivenName)
			checkStringPtr("FamilyName", userCopy.UserMetadata.FamilyName, tt.expected.UserMetadata.FamilyName)
			checkStringPtr("JobTitle", userCopy.UserMetadata.JobTitle, tt.expected.UserMetadata.JobTitle)
			checkStringPtr("Organization", userCopy.UserMetadata.Organization, tt.expected.UserMetadata.Organization)
			checkStringPtr("OrganizationDomain", userCopy.UserMetadata.OrganizationDomain, tt.expected.UserMetadata.OrganizationDomain)
			checkStringPtr("Country", userCopy.UserMetadata.Country, tt.expected.UserMetadata.Country)
			checkStringPtr("StateProvince", userCopy.UserMetadata.StateProvince, tt.expected.UserMetadata.StateProvince)
			checkStringPtr("City", userCopy.UserMetadata.City, tt.expected.UserMetadata.City)
			checkStringPtr("Address", userCopy.UserMetadata.Address, tt.expected.UserMetadata.Address)
			checkStringPtr("PostalCode", userCopy.UserMetadata.PostalCode, tt.expected.UserMetadata.PostalCode)
			checkStringPtr("PhoneNumber", userCopy.UserMetadata.PhoneNumber, tt.expected.UserMetadata.PhoneNumber)
			checkStringPtr("TShirtSize", userCopy.UserMetadata.TShirtSize, tt.expected.UserMetadata.TShirtSize)
			checkStringPtr("Bio", userCopy.UserMetadata.Bio, tt.expected.UserMetadata.Bio)
			checkStringPtr("Skills", userCopy.UserMetadata.Skills, tt.expected.UserMetadata.Skills)
			checkStringPtr("Picture", userCopy.UserMetadata.Picture, tt.expected.UserMetadata.Picture)
			checkStringPtr("Zoneinfo", userCopy.UserMetadata.Zoneinfo, tt.expected.UserMetadata.Zoneinfo)
		})
	}
}

func TestUserMetadata_userMetadataSanitize(t *testing.T) {
	t.Run("sanitize all fields", func(t *testing.T) {
		metadata := &UserMetadata{
			Name:               converters.StringPtr("  John Doe  "),
			GivenName:          converters.StringPtr("  John  "),
			FamilyName:         converters.StringPtr("  Doe  "),
			JobTitle:           converters.StringPtr("  Software Engineer  "),
			Organization:       converters.StringPtr("  ACME Corp  "),
			OrganizationDomain: converters.StringPtr("  acme.com  "),
			Country:            converters.StringPtr("  USA  "),
			StateProvince:      converters.StringPtr("  California  "),
			City:               converters.StringPtr("  San Francisco  "),
			Address:            converters.StringPtr("  123 Main St  "),
			PostalCode:         converters.StringPtr("  94102  "),
			PhoneNumber:        converters.StringPtr("  +1-555-123-4567  "),
			TShirtSize:         converters.StringPtr("  M  "),
			Bio:                converters.StringPtr("  Passionate engineer  "),
			Skills:             converters.StringPtr("  Go,  Python , Python, kubernetes  "),
			Picture:            converters.StringPtr("  https://example.com/pic.jpg  "),
			Zoneinfo:           converters.StringPtr("  America/Los_Angeles  "),
		}

		metadata.userMetadataSanitize()

		expected := map[string]string{
			"Name":               "John Doe",
			"GivenName":          "John",
			"FamilyName":         "Doe",
			"JobTitle":           "Software Engineer",
			"Organization":       "ACME Corp",
			"OrganizationDomain": "acme.com",
			"Country":            "USA",
			"StateProvince":      "California",
			"City":               "San Francisco",
			"Address":            "123 Main St",
			"PostalCode":         "94102",
			"PhoneNumber":        "+1-555-123-4567",
			"TShirtSize":         "M",
			"Bio":                "Passionate engineer",
			"Skills":             "Go, Python, kubernetes",
			"Picture":            "https://example.com/pic.jpg",
			"Zoneinfo":           "America/Los_Angeles",
		}

		checks := map[string]*string{
			"Name":               metadata.Name,
			"GivenName":          metadata.GivenName,
			"FamilyName":         metadata.FamilyName,
			"JobTitle":           metadata.JobTitle,
			"Organization":       metadata.Organization,
			"OrganizationDomain": metadata.OrganizationDomain,
			"Country":            metadata.Country,
			"StateProvince":      metadata.StateProvince,
			"City":               metadata.City,
			"Address":            metadata.Address,
			"PostalCode":         metadata.PostalCode,
			"PhoneNumber":        metadata.PhoneNumber,
			"TShirtSize":         metadata.TShirtSize,
			"Bio":                metadata.Bio,
			"Skills":             metadata.Skills,
			"Picture":            metadata.Picture,
			"Zoneinfo":           metadata.Zoneinfo,
		}

		for fieldName, got := range checks {
			want := expected[fieldName]
			if got == nil {
				t.Errorf("%s = nil, want %q", fieldName, want)
			} else if *got != want {
				t.Errorf("%s = %q, want %q", fieldName, *got, want)
			}
		}
	})

	t.Run("handle nil fields", func(t *testing.T) {
		metadata := &UserMetadata{
			Name:               converters.StringPtr("  John Doe  "),
			GivenName:          nil,
			FamilyName:         converters.StringPtr("  Doe  "),
			JobTitle:           nil,
			Organization:       converters.StringPtr("  ACME Corp  "),
			OrganizationDomain: converters.StringPtr("  acme.com  "),
		}

		metadata.userMetadataSanitize()

		if metadata.Name == nil || *metadata.Name != "John Doe" {
			t.Errorf("Name not sanitized correctly")
		}
		if metadata.GivenName != nil {
			t.Errorf("GivenName should remain nil")
		}
		if metadata.FamilyName == nil || *metadata.FamilyName != "Doe" {
			t.Errorf("FamilyName not sanitized correctly")
		}
		if metadata.JobTitle != nil {
			t.Errorf("JobTitle should remain nil")
		}
		if metadata.Organization == nil || *metadata.Organization != "ACME Corp" {
			t.Errorf("Organization not sanitized correctly")
		}
		if metadata.OrganizationDomain == nil || *metadata.OrganizationDomain != "acme.com" {
			t.Errorf("OrganizationDomain not sanitized correctly")
		}
	})

	t.Run("bio is truncated to the max length", func(t *testing.T) {
		metadata := &UserMetadata{
			Bio: converters.StringPtr("  " + strings.Repeat("a", bioMaxLength+100) + "  "),
		}

		metadata.userMetadataSanitize()

		if metadata.Bio == nil {
			t.Fatal("Bio = nil, want truncated value")
		}
		if got := len([]rune(*metadata.Bio)); got != bioMaxLength {
			t.Errorf("Bio length = %d, want %d", got, bioMaxLength)
		}
	})

	t.Run("every other string field is capped", func(t *testing.T) {
		// Auth0 merges user_metadata keys on PATCH, so an uncapped field lets
		// repeated updates grow the record far past anything a profile needs.
		huge := strings.Repeat("a", 512*1024)
		metadata := &UserMetadata{
			Picture:            converters.StringPtr(huge),
			Zoneinfo:           converters.StringPtr(huge),
			Name:               converters.StringPtr(huge),
			GivenName:          converters.StringPtr(huge),
			FamilyName:         converters.StringPtr(huge),
			JobTitle:           converters.StringPtr(huge),
			Organization:       converters.StringPtr(huge),
			OrganizationDomain: converters.StringPtr(huge),
			Country:            converters.StringPtr(huge),
			StateProvince:      converters.StringPtr(huge),
			City:               converters.StringPtr(huge),
			Address:            converters.StringPtr(huge),
			PostalCode:         converters.StringPtr(huge),
			PhoneNumber:        converters.StringPtr(huge),
			TShirtSize:         converters.StringPtr(huge),
		}

		metadata.userMetadataSanitize()

		want := map[string]struct {
			got   *string
			limit int
		}{
			"picture":             {metadata.Picture, pictureMaxLength},
			"zoneinfo":            {metadata.Zoneinfo, metadataFieldMaxLength},
			"name":                {metadata.Name, metadataFieldMaxLength},
			"given_name":          {metadata.GivenName, metadataFieldMaxLength},
			"family_name":         {metadata.FamilyName, metadataFieldMaxLength},
			"job_title":           {metadata.JobTitle, metadataFieldMaxLength},
			"organization":        {metadata.Organization, metadataFieldMaxLength},
			"organization_domain": {metadata.OrganizationDomain, metadataFieldMaxLength},
			"country":             {metadata.Country, metadataFieldMaxLength},
			"state_province":      {metadata.StateProvince, metadataFieldMaxLength},
			"city":                {metadata.City, metadataFieldMaxLength},
			"address":             {metadata.Address, addressMaxLength},
			"postal_code":         {metadata.PostalCode, metadataFieldMaxLength},
			"phone_number":        {metadata.PhoneNumber, metadataFieldMaxLength},
			"t_shirt_size":        {metadata.TShirtSize, metadataFieldMaxLength},
		}
		for field, tc := range want {
			if tc.got == nil {
				t.Fatalf("%s = nil, want truncated value", field)
			}
			if got := utf8.RuneCountInString(*tc.got); got != tc.limit {
				t.Errorf("%s length = %d, want %d", field, got, tc.limit)
			}
		}
	})

	t.Run("a value within the cap is kept whole", func(t *testing.T) {
		name := strings.Repeat("n", metadataFieldMaxLength)
		metadata := &UserMetadata{Name: converters.StringPtr("  " + name + "  ")}

		metadata.userMetadataSanitize()

		if metadata.Name == nil || *metadata.Name != name {
			t.Errorf("Name was altered although it fits the cap")
		}
	})

	t.Run("a multibyte field is truncated on a rune boundary without trailing space", func(t *testing.T) {
		value := strings.Repeat("é", metadataFieldMaxLength-1) + " " + strings.Repeat("é", 10)
		metadata := &UserMetadata{City: converters.StringPtr(value)}

		metadata.userMetadataSanitize()

		if metadata.City == nil {
			t.Fatal("City = nil, want truncated value")
		}
		if !utf8.ValidString(*metadata.City) {
			t.Error("City is not valid UTF-8 after truncation")
		}
		if want := strings.Repeat("é", metadataFieldMaxLength-1); *metadata.City != want {
			t.Errorf("City rune length = %d, want %d", utf8.RuneCountInString(*metadata.City), metadataFieldMaxLength-1)
		}
	})

	t.Run("multibyte bio is truncated on a rune boundary", func(t *testing.T) {
		metadata := &UserMetadata{
			Bio: converters.StringPtr(strings.Repeat("é", bioMaxLength+50)),
		}

		metadata.userMetadataSanitize()

		if metadata.Bio == nil {
			t.Fatal("Bio = nil, want truncated value")
		}
		if got := len([]rune(*metadata.Bio)); got != bioMaxLength {
			t.Errorf("Bio rune length = %d, want %d", got, bioMaxLength)
		}
		if !utf8.ValidString(*metadata.Bio) {
			t.Error("Bio is not valid UTF-8 after truncation")
		}
	})

	t.Run("skills: trims whitespace and rejoins with comma-space", func(t *testing.T) {
		metadata := &UserMetadata{
			Skills: converters.StringPtr("  Go , Python ,Kubernetes "),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "Go, Python, Kubernetes" {
			t.Errorf("Skills = %v, want %q", metadata.Skills, "Go, Python, Kubernetes")
		}
	})

	t.Run("skills: drops empty items", func(t *testing.T) {
		metadata := &UserMetadata{
			Skills: converters.StringPtr("Go,, ,Python,"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "Go, Python" {
			t.Errorf("Skills = %v, want %q", metadata.Skills, "Go, Python")
		}
	})

	t.Run("skills: all-empty input sanitizes to an empty value", func(t *testing.T) {
		// Every parsed item sanitizes away here, exercising the branch that
		// clears a user's stored skills to "" (the pointer stays non-nil,
		// so this PATCHes the field to empty rather than leaving it alone).
		metadata := &UserMetadata{
			Skills: converters.StringPtr(" , ,, "),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "" {
			t.Errorf("Skills = %v, want empty string", metadata.Skills)
		}
	})

	t.Run("skills: dedupes case-insensitively keeping first casing", func(t *testing.T) {
		metadata := &UserMetadata{
			Skills: converters.StringPtr("Go, python, GO, PYTHON, Rust"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "Go, python, Rust" {
			t.Errorf("Skills = %v, want %q", metadata.Skills, "Go, python, Rust")
		}
	})

	t.Run("skills: dedupes Unicode case variants beyond simple lowercase", func(t *testing.T) {
		// "Σ" (capital sigma), "σ" (lowercase sigma), and "ς" (final sigma) are
		// all the same letter under Unicode case folding, but strings.ToLower
		// leaves "ς" unchanged, so a naive lowercase comparison would treat it
		// as a distinct value. Use case folding here to catch a regression.
		metadata := &UserMetadata{
			Skills: converters.StringPtr("Σ, σ, ς, Go"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "Σ, Go" {
			t.Errorf("Skills = %v, want %q", metadata.Skills, "Σ, Go")
		}
	})

	t.Run("skills: raw input beyond skillsMaxRawLength is discarded before splitting", func(t *testing.T) {
		// Duplicates collapse to one entry, so a marker placed past the raw
		// boundary would fit under skillsMaxLength — it must never be seen.
		const repCount = 1001 // 1001 * len("dup,") = 4004 runes, crossing the 4000 boundary
		raw := strings.Repeat("dup,", repCount) + "UNIQUE_MARKER"
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "dup" {
			t.Errorf("Skills = %v, want %q (marker beyond the raw-length boundary must be discarded)", metadata.Skills, "dup")
		}
	})

	t.Run("skills: raw-length guard truncates on a rune boundary for multibyte input", func(t *testing.T) {
		// "é" is a single rune but 2 bytes in UTF-8, so this exercises the
		// guard's rune-boundary scan against a non-ASCII byte boundary.
		const repCount = 2001 // 2001 * 2 runes ("é" + ",") = 4002 runes, crossing the 4000 boundary
		raw := strings.Repeat("é,", repCount) + "UNIQUE_MARKER"
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "é" {
			t.Errorf("Skills = %v, want %q (marker beyond the raw-length boundary must be discarded)", metadata.Skills, "é")
		}
		if metadata.Skills != nil && !utf8.ValidString(*metadata.Skills) {
			t.Error("Skills is not valid UTF-8 after raw-length truncation")
		}
	})

	t.Run("skills: raw-length guard preserves content exactly at the boundary", func(t *testing.T) {
		// The two prior raw-length tests use all-duplicate content, so they
		// can't distinguish a correct 4000-rune cut from one that trims a
		// rune early: both an at-cap and an off-by-one-early cut dedupe to
		// the same "dup" result. "dup," is 4 runes; 999 repeats use exactly
		// 3996 runes, leaving exactly 4 runes of budget for "ENDS" so the
		// raw input lands at precisely skillsMaxRawLength runes with
		// nothing to spare.
		const repCount = 999
		raw := strings.Repeat("dup,", repCount) + "ENDS"
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "dup, ENDS" {
			t.Errorf("Skills = %v, want %q (content exactly at the raw-length boundary must survive untouched)", metadata.Skills, "dup, ENDS")
		}
	})

	t.Run("skills: raw-length guard keeps the last item when the cut lands exactly on a delimiter", func(t *testing.T) {
		// "dup," x999 (3996 runes) + "abcd" (4 runes) lands exactly at the
		// skillsMaxRawLength boundary (4000 runes), with the very next rune
		// being the comma that follows "abcd". That comma is the excluded
		// (4001st) rune, so the kept 4000 runes already end on a complete
		// item — "abcd" must survive, not be dropped by an unconditional
		// back-off to the previous comma.
		const repCount = 999
		raw := strings.Repeat("dup,", repCount) + "abcd" + "," + "extra_marker"
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "dup, abcd" {
			t.Errorf("Skills = %v, want %q (item ending exactly at the raw-length boundary must survive)", metadata.Skills, "dup, abcd")
		}
	})

	t.Run("skills: raw-length guard discards the fragment when the cut lands inside the first item", func(t *testing.T) {
		// A single item with no commas at all is longer than
		// skillsMaxRawLength, so the cut lands mid-item with no prior comma
		// to back off to. The partial fragment must be discarded entirely,
		// not kept and later processed as a fabricated skill.
		raw := strings.Repeat("x", skillsMaxRawLength+50)
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "" {
			t.Errorf("Skills = %v, want empty string (partial first-item fragment must not be kept)", metadata.Skills)
		}
	})

	t.Run("skills: raw-length guard drops a mid-item fragment after a complete item", func(t *testing.T) {
		// "dup," x999 = 3996 runes, so the kept 4000 runes end 4 runes into
		// "PARTIAL_SKILL" ("PART"); that fragment is under skillsMaxLength, so
		// only the back-off keeps it out. Without the back-off this would
		// yield "dup, PART".
		const repCount = 999
		raw := strings.Repeat("dup,", repCount) + "PARTIAL_SKILL"
		metadata := &UserMetadata{
			Skills: converters.StringPtr(raw),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "dup" {
			t.Errorf("Skills = %v, want %q (mid-item fragment must be dropped)", metadata.Skills, "dup")
		}
	})

	t.Run("skills: caps item count at skillsMaxCount", func(t *testing.T) {
		items := make([]string, skillsMaxCount+10)
		for i := range items {
			items[i] = fmt.Sprintf("skill%d", i)
		}
		metadata := &UserMetadata{
			Skills: converters.StringPtr(strings.Join(items, ",")),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil {
			t.Fatal("Skills = nil, want capped value")
		}
		// Pin which items survive, not just how many: the scanner's
		// first-50-unique-wins contract (user.go, len(cleaned) <
		// skillsMaxCount) is only enforced by this loop condition, so an
		// unrelated refactor (buffered split, map-backed set) could keep a
		// different 50 items, or reorder them, and still pass a count-only
		// check.
		want := strings.Join(items[:skillsMaxCount], ", ")
		if got := *metadata.Skills; got != want {
			t.Errorf("Skills = %q, want %q", got, want)
		}
	})

	t.Run("skills: truncated to skillsMaxLength characters", func(t *testing.T) {
		metadata := &UserMetadata{
			Skills: converters.StringPtr(strings.Repeat("a", skillsMaxLength+100)),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil {
			t.Fatal("Skills = nil, want truncated value")
		}
		if got := len([]rune(*metadata.Skills)); got != skillsMaxLength {
			t.Errorf("Skills length = %d, want %d", got, skillsMaxLength)
		}
	})

	t.Run("skills: truncation landing on a separator boundary drops the dangling separator", func(t *testing.T) {
		// Joined length is 1998 + len(", ") + len("Go") = 2002, so truncating
		// to skillsMaxLength (2000) runes cuts exactly after the separator,
		// which would otherwise leave a trailing ", " with "Go" dropped.
		first := strings.Repeat("x", skillsMaxLength-2)
		metadata := &UserMetadata{
			Skills: converters.StringPtr(first + "," + "Go"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil {
			t.Fatal("Skills = nil, want truncated value")
		}
		got := *metadata.Skills
		if strings.HasSuffix(got, ", ") || strings.HasSuffix(got, ",") {
			t.Errorf("Skills = %q, must not end with a dangling separator", got)
		}
		if got != first {
			t.Errorf("Skills = %q, want %q", got, first)
		}
	})

	t.Run("skills: truncation landing inside an item drops the whole item, not a fragment", func(t *testing.T) {
		// Joined length is 1990 + len(", ") + len("Kubernetes") = 2002, so
		// truncating to skillsMaxLength (2000) runes would land 8 runes
		// into "Kubernetes" ("Kubernet"). That fragment must never be
		// stored as a fabricated skill the user never entered.
		first := strings.Repeat("x", skillsMaxLength-10)
		metadata := &UserMetadata{
			Skills: converters.StringPtr(first + "," + "Kubernetes"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil {
			t.Fatal("Skills = nil, want truncated value")
		}
		got := *metadata.Skills
		if strings.Contains(got, "Kubernet") {
			t.Errorf("Skills = %q, must not contain a partial item fragment", got)
		}
		if got != first {
			t.Errorf("Skills = %q, want %q", got, first)
		}
	})

	t.Run("skills: a later item that fits whole survives even though an earlier oversized item was dropped", func(t *testing.T) {
		// "x"*1996 fits alone (used=1996). "Rust" doesn't fit (1996+2+4=2002)
		// and must be dropped whole, but the scan must continue rather than
		// stop there: "Go" fits exactly (1996+2+2=2000) and must survive.
		first := strings.Repeat("x", skillsMaxLength-4)
		metadata := &UserMetadata{
			Skills: converters.StringPtr(first + ",Rust,Go"),
		}

		metadata.userMetadataSanitize()

		want := first + ", Go"
		if metadata.Skills == nil || *metadata.Skills != want {
			t.Errorf("Skills = %v, want %q (a later fitting item must not be dropped along with an earlier oversized one)", metadata.Skills, want)
		}
	})

	t.Run("skills: an oversized first item is dropped whole, not stored as a fabricated fragment, when a later item fits", func(t *testing.T) {
		// The first item alone exceeds skillsMaxLength (2001 > 2000), but a
		// later item ("Go") fits on its own. The oversized item must be
		// dropped whole rather than hard-truncated into a fragment the user
		// never entered; "Go" must survive.
		metadata := &UserMetadata{
			Skills: converters.StringPtr(strings.Repeat("x", skillsMaxLength+1) + ",Go"),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil || *metadata.Skills != "Go" {
			t.Errorf("Skills = %v, want %q (oversized first item must be dropped whole, not truncated, when a later item fits)", metadata.Skills, "Go")
		}
	})

	t.Run("skills: joined value landing exactly on skillsMaxLength survives whole", func(t *testing.T) {
		// 1996 + len(", ") + len("Go") = 2000 exactly; using >= instead of >
		// in the fit check would drop "Go" even though it fits precisely.
		first := strings.Repeat("x", skillsMaxLength-4)
		metadata := &UserMetadata{
			Skills: converters.StringPtr(first + ",Go"),
		}

		metadata.userMetadataSanitize()

		want := first + ", Go"
		if metadata.Skills == nil || *metadata.Skills != want {
			t.Errorf("Skills = %v, want a value of exactly %d runes ending in %q", metadata.Skills, skillsMaxLength, ", Go")
		}
	})

	t.Run("multibyte skills is truncated on a rune boundary", func(t *testing.T) {
		metadata := &UserMetadata{
			Skills: converters.StringPtr(strings.Repeat("é", skillsMaxLength+50)),
		}

		metadata.userMetadataSanitize()

		if metadata.Skills == nil {
			t.Fatal("Skills = nil, want truncated value")
		}
		if got := len([]rune(*metadata.Skills)); got != skillsMaxLength {
			t.Errorf("Skills rune length = %d, want %d", got, skillsMaxLength)
		}
		if !utf8.ValidString(*metadata.Skills) {
			t.Error("Skills is not valid UTF-8 after truncation")
		}
	})
}

func TestUser_buildIndexKey(t *testing.T) {
	tests := []struct {
		name         string
		kind         string
		data         string
		expectedHash string
	}{
		{
			name:         "simple email data",
			kind:         "email",
			data:         "user@example.com",
			expectedHash: "b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514", // SHA256 of "user@example.com"
		},
		{
			name:         "empty data",
			kind:         "email",
			data:         "",
			expectedHash: "",
		},
		{
			name:         "data with special characters",
			kind:         "email",
			data:         "user+test@example.com",
			expectedHash: "", // Will be calculated in test
		},
		{
			name:         "unicode data",
			kind:         "email",
			data:         "用户@example.com",
			expectedHash: "", // Will be calculated in test
		},
		{
			name:         "long data string",
			kind:         "email",
			data:         strings.Repeat("a", 1000),
			expectedHash: "", // Will be calculated in test
		},
		{
			name:         "different kind same data",
			kind:         "username",
			data:         "user@example.com",
			expectedHash: "b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514", // Same hash as kind doesn't affect hash
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := User{}
			ctx := context.Background()

			result := user.buildIndexKey(ctx, tt.kind, tt.data)

			// Calculate expected hash if not provided
			expectedHash := tt.expectedHash
			if expectedHash == "" {
				hash := sha256.Sum256([]byte(tt.data))
				expectedHash = hex.EncodeToString(hash[:])
			}

			// Verify the result matches expected hash
			if result != expectedHash {
				t.Errorf("buildIndexKey() = %q, want %q", result, expectedHash)
			}

			// Verify the result is a valid hex string of correct length (64 chars for SHA256)
			if len(result) != 64 {
				t.Errorf("buildIndexKey() result length = %d, want 64", len(result))
			}

			// Verify it's valid hex
			if _, err := hex.DecodeString(result); err != nil {
				t.Errorf("buildIndexKey() result is not valid hex: %v", err)
			}
		})
	}
}

func TestUser_buildIndexKey_Consistency(t *testing.T) {
	// Test that the same input always produces the same output
	user := User{}
	ctx := context.Background()
	data := "test@example.com"
	kind := "email"

	result1 := user.buildIndexKey(ctx, kind, data)
	result2 := user.buildIndexKey(ctx, kind, data)

	if result1 != result2 {
		t.Errorf("buildIndexKey() not consistent: first=%q, second=%q", result1, result2)
	}
}

func TestUser_BuildEmailIndexKey(t *testing.T) {
	tests := []struct {
		name         string
		primaryEmail string
		expected     string
	}{
		{
			name:         "simple email",
			primaryEmail: "user@example.com",
			expected:     "", // Will be calculated
		},
		{
			name:         "email with uppercase",
			primaryEmail: "USER@EXAMPLE.COM",
			expected:     "", // Should be same as lowercase version
		},
		{
			name:         "email with mixed case",
			primaryEmail: "User@Example.Com",
			expected:     "", // Should be same as lowercase version
		},
		{
			name:         "email with leading/trailing spaces",
			primaryEmail: "  user@example.com  ",
			expected:     "", // Should be same as trimmed version
		},
		{
			name:         "email with leading/trailing spaces and mixed case",
			primaryEmail: "  USER@EXAMPLE.COM  ",
			expected:     "", // Should be same as trimmed lowercase version
		},
		{
			name:         "empty email",
			primaryEmail: "",
			expected:     "",
		},
		{
			name:         "email with only spaces",
			primaryEmail: "   ",
			expected:     "",
		},
		{
			name:         "email with plus sign",
			primaryEmail: "user+test@example.com",
			expected:     "", // Will be calculated
		},
		{
			name:         "email with dots in local part",
			primaryEmail: "user.name@example.com",
			expected:     "", // Will be calculated
		},
		{
			name:         "email with subdomain",
			primaryEmail: "user@mail.example.com",
			expected:     "", // Will be calculated
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := User{PrimaryEmail: tt.primaryEmail}
			ctx := context.Background()

			result := user.BuildEmailIndexKey(ctx)

			// Calculate expected hash
			var expectedHash string
			if tt.expected != "" {
				expectedHash = tt.expected
			} else {
				// Check if this is a case where we expect empty string explicitly
				normalizedEmail := strings.TrimSpace(strings.ToLower(tt.primaryEmail))
				if normalizedEmail == "" {
					expectedHash = "" // Empty emails should return empty string
				} else {
					hash := sha256.Sum256([]byte(normalizedEmail))
					expectedHash = hex.EncodeToString(hash[:])
				}
			}

			if result != expectedHash {
				t.Errorf("BuildEmailIndexKey() = %q, want %q", result, expectedHash)
			}
			// Verify it's valid hex
			if result == "" {
				if _, err := hex.DecodeString(result); err != nil {
					t.Errorf("BuildEmailIndexKey() result is not valid hex: %v", err)
				}
			}
		})
	}
}

func TestUser_BuildSubIndexKey(t *testing.T) {
	tests := []struct {
		name     string
		sub      string
		expected string
	}{
		{
			name:     "valid sub",
			sub:      "auth0|123456789",
			expected: "", // Will be calculated
		},
		{
			name:     "empty sub",
			sub:      "",
			expected: "",
		},
		{
			name:     "sub with whitespace",
			sub:      "  auth0|123456789  ",
			expected: "", // Will be calculated (should be trimmed)
		},
		{
			name:     "sub with uppercase",
			sub:      "AUTH0|123456789",
			expected: "", // Will be calculated (should be lowercase)
		},
		{
			name:     "sub with mixed case and whitespace",
			sub:      "  Auth0|123456789  ",
			expected: "", // Will be calculated (should be trimmed and lowercase)
		},
		{
			name:     "only whitespace",
			sub:      "   ",
			expected: "",
		},
		{
			name:     "google oauth sub",
			sub:      "google-oauth2|123456789012345678901",
			expected: "", // Will be calculated
		},
		{
			name:     "github oauth sub",
			sub:      "github|12345678",
			expected: "", // Will be calculated
		},
		{
			name:     "sub with special characters",
			sub:      "provider|user@domain.com",
			expected: "", // Will be calculated
		},
		{
			name:     "long sub string",
			sub:      "provider|" + strings.Repeat("a", 100),
			expected: "", // Will be calculated
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := User{Sub: tt.sub}
			ctx := context.Background()

			result := user.BuildSubIndexKey(ctx)

			// Calculate expected hash
			var expectedHash string
			if tt.expected != "" {
				expectedHash = tt.expected
			} else {
				// Check if this is a case where we expect empty string explicitly
				normalizedSub := strings.TrimSpace(strings.ToLower(tt.sub))
				if normalizedSub == "" {
					expectedHash = "" // Empty subs should return empty string
				} else {
					hash := sha256.Sum256([]byte(normalizedSub))
					expectedHash = hex.EncodeToString(hash[:])
				}
			}

			if result != expectedHash {
				t.Errorf("BuildSubIndexKey() = %q, want %q", result, expectedHash)
			}

			// Verify it's valid hex if not empty
			if result != "" {
				if _, err := hex.DecodeString(result); err != nil {
					t.Errorf("BuildSubIndexKey() result is not valid hex: %v", err)
				}
				// Verify the result is a valid hex string of correct length (64 chars for SHA256)
				if len(result) != 64 {
					t.Errorf("BuildSubIndexKey() result length = %d, want 64", len(result))
				}
			}
		})
	}
}

func TestUser_BuildSubIndexKey_Normalization(t *testing.T) {
	// Test that normalization works correctly (trimming and lowercase)
	testCases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "uppercase to lowercase",
			input:    "AUTH0|123456789",
			expected: "auth0|123456789",
		},
		{
			name:     "leading and trailing whitespace",
			input:    "  auth0|123456789  ",
			expected: "auth0|123456789",
		},
		{
			name:     "mixed case with whitespace",
			input:    "  Auth0|User123  ",
			expected: "auth0|user123",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user1 := User{Sub: tc.input}
			user2 := User{Sub: tc.expected}
			ctx := context.Background()

			result1 := user1.BuildSubIndexKey(ctx)
			result2 := user2.BuildSubIndexKey(ctx)

			if result1 != result2 {
				t.Errorf("BuildSubIndexKey() normalization failed: input %q gave %q, expected %q gave %q",
					tc.input, result1, tc.expected, result2)
			}

			// Verify the normalized result matches expected hash
			hash := sha256.Sum256([]byte(tc.expected))
			expectedHash := hex.EncodeToString(hash[:])

			if result1 != expectedHash {
				t.Errorf("BuildSubIndexKey() = %q, want %q for normalized input", result1, expectedHash)
			}
		})
	}
}

func TestUser_BuildSubIndexKey_Consistency(t *testing.T) {
	// Test that the same input always produces the same output
	user := User{Sub: "auth0|123456789"}
	ctx := context.Background()

	result1 := user.BuildSubIndexKey(ctx)
	result2 := user.BuildSubIndexKey(ctx)

	if result1 != result2 {
		t.Errorf("BuildSubIndexKey() not consistent: first=%q, second=%q", result1, result2)
	}

	// Verify it's not empty and is valid hex
	if result1 == "" {
		t.Error("BuildSubIndexKey() returned empty string for valid sub")
	}

	if _, err := hex.DecodeString(result1); err != nil {
		t.Errorf("BuildSubIndexKey() result is not valid hex: %v", err)
	}

	if len(result1) != 64 {
		t.Errorf("BuildSubIndexKey() result length = %d, want 64", len(result1))
	}
}

func TestUser_BuildSubIndexKey_EdgeCases(t *testing.T) {
	tests := []struct {
		name        string
		sub         string
		expectEmpty bool
	}{
		{
			name:        "nil-like empty string",
			sub:         "",
			expectEmpty: true,
		},
		{
			name:        "only spaces",
			sub:         "   ",
			expectEmpty: true,
		},
		{
			name:        "only tabs",
			sub:         "\t\t\t",
			expectEmpty: true,
		},
		{
			name:        "mixed whitespace",
			sub:         " \t \n ",
			expectEmpty: true,
		},
		{
			name:        "single character",
			sub:         "a",
			expectEmpty: false,
		},
		{
			name:        "unicode characters",
			sub:         "provider|用户123",
			expectEmpty: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := User{Sub: tt.sub}
			ctx := context.Background()

			result := user.BuildSubIndexKey(ctx)

			if tt.expectEmpty {
				if result != "" {
					t.Errorf("BuildSubIndexKey() = %q, expected empty string", result)
				}
			} else {
				if result == "" {
					t.Error("BuildSubIndexKey() returned empty string, expected non-empty")
				}
				// Verify it's valid hex
				if _, err := hex.DecodeString(result); err != nil {
					t.Errorf("BuildSubIndexKey() result is not valid hex: %v", err)
				}
				if len(result) != 64 {
					t.Errorf("BuildSubIndexKey() result length = %d, want 64", len(result))
				}
			}
		})
	}
}

func TestUser_BuildEmailIndexKey_Normalization(t *testing.T) {
	// Test that different representations of the same email produce the same hash
	ctx := context.Background()

	testCases := []struct {
		name   string
		emails []string // All should produce the same hash
	}{
		{
			name: "case normalization",
			emails: []string{
				"user@example.com",
				"USER@EXAMPLE.COM",
				"User@Example.Com",
				"uSeR@eXaMpLe.CoM",
			},
		},
		{
			name: "whitespace normalization",
			emails: []string{
				"user@example.com",
				"  user@example.com",
				"user@example.com  ",
				"  user@example.com  ",
				"\t user@example.com \n",
			},
		},
		{
			name: "combined normalization",
			emails: []string{
				"user@example.com",
				"  USER@EXAMPLE.COM  ",
				"\t User@Example.Com \n",
				"uSeR@eXaMpLe.CoM",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var hashes []string

			for _, email := range tc.emails {
				user := User{PrimaryEmail: email}
				hash := user.BuildEmailIndexKey(ctx)
				hashes = append(hashes, hash)
			}

			// All hashes should be identical
			firstHash := hashes[0]
			for i, hash := range hashes {
				if hash != firstHash {
					t.Errorf("Email %q (index %d) produced hash %q, expected %q",
						tc.emails[i], i, hash, firstHash)
				}
			}
		})
	}
}

func TestUser_BuildEmailIndexKey_Consistency(t *testing.T) {
	// Test that multiple calls with the same user produce the same result
	user := User{PrimaryEmail: "test@example.com"}
	ctx := context.Background()

	result1 := user.BuildEmailIndexKey(ctx)
	result2 := user.BuildEmailIndexKey(ctx)

	if result1 != result2 {
		t.Errorf("BuildEmailIndexKey() not consistent: first=%q, second=%q", result1, result2)
	}
}

func TestUserMetadata_Patch(t *testing.T) {
	tests := []struct {
		name           string
		original       *UserMetadata
		update         *UserMetadata
		expectedResult bool
		expectedFinal  *UserMetadata
	}{
		{
			name:           "nil update returns false",
			original:       &UserMetadata{Name: converters.StringPtr("John")},
			update:         nil,
			expectedResult: false,
			expectedFinal:  &UserMetadata{Name: converters.StringPtr("John")},
		},
		{
			name:           "update single field",
			original:       &UserMetadata{Name: converters.StringPtr("John")},
			update:         &UserMetadata{GivenName: converters.StringPtr("Johnny")},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Johnny"),
			},
		},
		{
			name: "update multiple fields",
			original: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Johnny"),
			},
			update: &UserMetadata{
				FamilyName:         converters.StringPtr("Doe"),
				JobTitle:           converters.StringPtr("Engineer"),
				Organization:       converters.StringPtr("ACME"),
				OrganizationDomain: converters.StringPtr("acme.com"),
			},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Name:               converters.StringPtr("John"),
				GivenName:          converters.StringPtr("Johnny"),
				FamilyName:         converters.StringPtr("Doe"),
				JobTitle:           converters.StringPtr("Engineer"),
				Organization:       converters.StringPtr("ACME"),
				OrganizationDomain: converters.StringPtr("acme.com"),
			},
		},
		{
			name: "overwrite existing fields",
			original: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Johnny"),
				JobTitle:  converters.StringPtr("Developer"),
			},
			update: &UserMetadata{
				GivenName: converters.StringPtr("Jon"),
				JobTitle:  converters.StringPtr("Senior Engineer"),
			},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Jon"),
				JobTitle:  converters.StringPtr("Senior Engineer"),
			},
		},
		{
			name:     "update all fields",
			original: &UserMetadata{},
			update: &UserMetadata{
				Picture:            converters.StringPtr("pic.jpg"),
				Zoneinfo:           converters.StringPtr("UTC"),
				Name:               converters.StringPtr("John Doe"),
				GivenName:          converters.StringPtr("John"),
				FamilyName:         converters.StringPtr("Doe"),
				JobTitle:           converters.StringPtr("Engineer"),
				Organization:       converters.StringPtr("ACME Corp"),
				OrganizationDomain: converters.StringPtr("acme.com"),
				Country:            converters.StringPtr("USA"),
				StateProvince:      converters.StringPtr("CA"),
				City:               converters.StringPtr("SF"),
				Address:            converters.StringPtr("123 Main St"),
				PostalCode:         converters.StringPtr("94102"),
				PhoneNumber:        converters.StringPtr("+1-555-1234"),
				TShirtSize:         converters.StringPtr("L"),
				Bio:                converters.StringPtr("Engineer bio"),
				Skills:             converters.StringPtr("Go, Python"),
			},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Picture:            converters.StringPtr("pic.jpg"),
				Zoneinfo:           converters.StringPtr("UTC"),
				Name:               converters.StringPtr("John Doe"),
				GivenName:          converters.StringPtr("John"),
				FamilyName:         converters.StringPtr("Doe"),
				JobTitle:           converters.StringPtr("Engineer"),
				Organization:       converters.StringPtr("ACME Corp"),
				OrganizationDomain: converters.StringPtr("acme.com"),
				Country:            converters.StringPtr("USA"),
				StateProvince:      converters.StringPtr("CA"),
				City:               converters.StringPtr("SF"),
				Address:            converters.StringPtr("123 Main St"),
				PostalCode:         converters.StringPtr("94102"),
				PhoneNumber:        converters.StringPtr("+1-555-1234"),
				TShirtSize:         converters.StringPtr("L"),
				Bio:                converters.StringPtr("Engineer bio"),
				Skills:             converters.StringPtr("Go, Python"),
			},
		},
		{
			name:           "update skills field",
			original:       &UserMetadata{},
			update:         &UserMetadata{Skills: converters.StringPtr("Go, Python")},
			expectedResult: true,
			expectedFinal:  &UserMetadata{Skills: converters.StringPtr("Go, Python")},
		},
		{
			name:           "nil skills update preserves existing skills",
			original:       &UserMetadata{Skills: converters.StringPtr("Go, Python")},
			update:         &UserMetadata{Name: converters.StringPtr("John")},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Name:   converters.StringPtr("John"),
				Skills: converters.StringPtr("Go, Python"),
			},
		},
		{
			name: "update with nil fields (no change)",
			original: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Johnny"),
			},
			update: &UserMetadata{
				Name:      nil,
				GivenName: nil,
				JobTitle:  nil,
			},
			expectedResult: false,
			expectedFinal: &UserMetadata{
				Name:      converters.StringPtr("John"),
				GivenName: converters.StringPtr("Johnny"),
			},
		},
		{
			name: "mixed nil and non-nil updates",
			original: &UserMetadata{
				Name:     converters.StringPtr("John"),
				JobTitle: converters.StringPtr("Developer"),
			},
			update: &UserMetadata{
				Name:               nil,                            // Should not update
				GivenName:          converters.StringPtr("Johnny"), // Should update
				JobTitle:           nil,                            // Should not update
				Organization:       converters.StringPtr("ACME"),   // Should update
				OrganizationDomain: converters.StringPtr("acme.com"),
			},
			expectedResult: true,
			expectedFinal: &UserMetadata{
				Name:               converters.StringPtr("John"),
				GivenName:          converters.StringPtr("Johnny"),
				JobTitle:           converters.StringPtr("Developer"),
				Organization:       converters.StringPtr("ACME"),
				OrganizationDomain: converters.StringPtr("acme.com"),
			},
		},
		{
			name:           "empty update object",
			original:       &UserMetadata{Name: converters.StringPtr("John")},
			update:         &UserMetadata{},
			expectedResult: false,
			expectedFinal:  &UserMetadata{Name: converters.StringPtr("John")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Make a deep copy of original to avoid modifying test data
			originalCopy := &UserMetadata{}
			if tt.original != nil {
				*originalCopy = *tt.original
				// Copy pointer fields
				if tt.original.Picture != nil {
					originalCopy.Picture = converters.StringPtr(*tt.original.Picture)
				}
				if tt.original.Zoneinfo != nil {
					originalCopy.Zoneinfo = converters.StringPtr(*tt.original.Zoneinfo)
				}
				if tt.original.Name != nil {
					originalCopy.Name = converters.StringPtr(*tt.original.Name)
				}
				if tt.original.GivenName != nil {
					originalCopy.GivenName = converters.StringPtr(*tt.original.GivenName)
				}
				if tt.original.FamilyName != nil {
					originalCopy.FamilyName = converters.StringPtr(*tt.original.FamilyName)
				}
				if tt.original.JobTitle != nil {
					originalCopy.JobTitle = converters.StringPtr(*tt.original.JobTitle)
				}
				if tt.original.Organization != nil {
					originalCopy.Organization = converters.StringPtr(*tt.original.Organization)
				}
				if tt.original.OrganizationDomain != nil {
					originalCopy.OrganizationDomain = converters.StringPtr(*tt.original.OrganizationDomain)
				}
				if tt.original.Country != nil {
					originalCopy.Country = converters.StringPtr(*tt.original.Country)
				}
				if tt.original.StateProvince != nil {
					originalCopy.StateProvince = converters.StringPtr(*tt.original.StateProvince)
				}
				if tt.original.City != nil {
					originalCopy.City = converters.StringPtr(*tt.original.City)
				}
				if tt.original.Address != nil {
					originalCopy.Address = converters.StringPtr(*tt.original.Address)
				}
				if tt.original.PostalCode != nil {
					originalCopy.PostalCode = converters.StringPtr(*tt.original.PostalCode)
				}
				if tt.original.PhoneNumber != nil {
					originalCopy.PhoneNumber = converters.StringPtr(*tt.original.PhoneNumber)
				}
				if tt.original.TShirtSize != nil {
					originalCopy.TShirtSize = converters.StringPtr(*tt.original.TShirtSize)
				}
				if tt.original.Bio != nil {
					originalCopy.Bio = converters.StringPtr(*tt.original.Bio)
				}
				if tt.original.Skills != nil {
					originalCopy.Skills = converters.StringPtr(*tt.original.Skills)
				}
			}

			result := originalCopy.Patch(tt.update)

			// Check return value
			if result != tt.expectedResult {
				t.Errorf("Patch() returned %v, expected %v", result, tt.expectedResult)
			}

			// Check final state
			checkStringPtr := func(fieldName string, got, want *string) {
				if (got == nil) != (want == nil) {
					t.Errorf("%s pointer mismatch: got nil=%v, want nil=%v", fieldName, got == nil, want == nil)
					return
				}
				if got != nil && want != nil && *got != *want {
					t.Errorf("%s = %q, want %q", fieldName, *got, *want)
				}
			}

			checkStringPtr("Picture", originalCopy.Picture, tt.expectedFinal.Picture)
			checkStringPtr("Zoneinfo", originalCopy.Zoneinfo, tt.expectedFinal.Zoneinfo)
			checkStringPtr("Name", originalCopy.Name, tt.expectedFinal.Name)
			checkStringPtr("GivenName", originalCopy.GivenName, tt.expectedFinal.GivenName)
			checkStringPtr("FamilyName", originalCopy.FamilyName, tt.expectedFinal.FamilyName)
			checkStringPtr("JobTitle", originalCopy.JobTitle, tt.expectedFinal.JobTitle)
			checkStringPtr("Organization", originalCopy.Organization, tt.expectedFinal.Organization)
			checkStringPtr("OrganizationDomain", originalCopy.OrganizationDomain, tt.expectedFinal.OrganizationDomain)
			checkStringPtr("Country", originalCopy.Country, tt.expectedFinal.Country)
			checkStringPtr("StateProvince", originalCopy.StateProvince, tt.expectedFinal.StateProvince)
			checkStringPtr("City", originalCopy.City, tt.expectedFinal.City)
			checkStringPtr("Address", originalCopy.Address, tt.expectedFinal.Address)
			checkStringPtr("PostalCode", originalCopy.PostalCode, tt.expectedFinal.PostalCode)
			checkStringPtr("PhoneNumber", originalCopy.PhoneNumber, tt.expectedFinal.PhoneNumber)
			checkStringPtr("TShirtSize", originalCopy.TShirtSize, tt.expectedFinal.TShirtSize)
			checkStringPtr("Bio", originalCopy.Bio, tt.expectedFinal.Bio)
			checkStringPtr("Skills", originalCopy.Skills, tt.expectedFinal.Skills)
		})
	}
}

func TestUserMetadata_Patch_Idempotency(t *testing.T) {
	// Test that applying the same patch multiple times produces the same result
	update := &UserMetadata{
		GivenName:          converters.StringPtr("Johnny"),
		Organization:       converters.StringPtr("ACME"),
		OrganizationDomain: converters.StringPtr("acme.com"),
	}

	// Make copies for multiple patch operations
	copy1 := &UserMetadata{
		Name:     converters.StringPtr("John"),
		JobTitle: converters.StringPtr("Developer"),
	}
	copy2 := &UserMetadata{
		Name:     converters.StringPtr("John"),
		JobTitle: converters.StringPtr("Developer"),
	}

	// Apply patch once
	result1 := copy1.Patch(update)

	// Apply patch again to the already patched object
	result2 := copy1.Patch(update)

	// Apply patch to fresh copy
	result3 := copy2.Patch(update)

	// First application should return true (changes made)
	if !result1 {
		t.Errorf("First patch application should return true")
	}

	// Second application should return true (still overwrites even with same values)
	if !result2 {
		t.Errorf("Second patch application should return true")
	}

	// Third application should return true
	if !result3 {
		t.Errorf("Third patch application should return true")
	}

	// Final states should be identical
	if copy1.Name == nil || copy2.Name == nil || *copy1.Name != *copy2.Name {
		t.Errorf("Name fields don't match after multiple patches")
	}
	if copy1.GivenName == nil || copy2.GivenName == nil || *copy1.GivenName != *copy2.GivenName {
		t.Errorf("GivenName fields don't match after multiple patches")
	}
	if copy1.JobTitle == nil || copy2.JobTitle == nil || *copy1.JobTitle != *copy2.JobTitle {
		t.Errorf("JobTitle fields don't match after multiple patches")
	}
	if copy1.Organization == nil || copy2.Organization == nil || *copy1.Organization != *copy2.Organization {
		t.Errorf("Organization fields don't match after multiple patches")
	}
	if copy1.OrganizationDomain == nil || copy2.OrganizationDomain == nil || *copy1.OrganizationDomain != *copy2.OrganizationDomain {
		t.Errorf("OrganizationDomain fields don't match after multiple patches")
	}
}

// TestUser_InternalAccountFieldsAreNeverSerialised verifies that the nickname
// and the administrator block can neither be supplied through a JSON or YAML
// body nor leave the service in one.
func TestUser_InternalAccountFieldsAreNeverSerialised(t *testing.T) {
	var fromJSON User
	if err := json.Unmarshal([]byte(`{"user_id":"auth0|jdoe","blocked":true,"nickname":"x"}`), &fromJSON); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if fromJSON.Blocked != nil || fromJSON.Nickname != "" {
		t.Errorf("JSON input set Blocked=%v Nickname=%q, want neither", fromJSON.Blocked, fromJSON.Nickname)
	}

	var fromYAML User
	if err := yaml.Unmarshal([]byte("user_id: auth0|jdoe\nblocked: true\nnickname: x\n"), &fromYAML); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	if fromYAML.Blocked != nil || fromYAML.Nickname != "" {
		t.Errorf("YAML input set Blocked=%v Nickname=%q, want neither", fromYAML.Blocked, fromYAML.Nickname)
	}

	blocked := true
	user := User{UserID: "auth0|jdoe", Blocked: &blocked, Nickname: "x"}

	asJSON, err := json.Marshal(user)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	asYAML, err := yaml.Marshal(user)
	if err != nil {
		t.Fatalf("marshal YAML: %v", err)
	}
	for _, out := range []string{string(asJSON), string(asYAML)} {
		if strings.Contains(out, "blocked") || strings.Contains(out, "nickname") {
			t.Errorf("serialized user holds an internal account field: %s", out)
		}
	}
}
