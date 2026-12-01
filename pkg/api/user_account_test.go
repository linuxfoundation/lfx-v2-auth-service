// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package api

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The JSON of each type is the contract a consumer decodes, so it is pinned
// byte for byte.
func TestWireFormat(t *testing.T) {
	blocked := false

	tests := []struct {
		name  string
		value any
		want  string
	}{
		{
			name:  "read request by user id",
			value: UserAccountReadRequest{UserID: "auth0|jdoe"},
			want:  `{"user_id":"auth0|jdoe"}`,
		},
		{
			name:  "read request by username",
			value: UserAccountReadRequest{Username: "jdoe"},
			want:  `{"username":"jdoe"}`,
		},
		{
			name: "read reply with an account",
			value: UserAccountReadResponse{Success: true, Data: &UserAccount{
				Username: "jdoe",
				Name:     "Jo Doe",
				Blocked:  &blocked,
				Emails: []UserAccountEmail{
					{Email: "jdoe@example.test", Primary: true, Verified: true},
					{Email: "j.doe@example.test"},
				},
				Logins: []UserAccountLogin{
					{Provider: "github", Handle: "jdoe-gh"},
					{Provider: "google-oauth2"},
				},
			}},
			want: `{"success":true,"data":{"username":"jdoe","name":"Jo Doe","blocked":false,` +
				`"emails":[{"email":"jdoe@example.test","primary":true,"verified":true},` +
				`{"email":"j.doe@example.test","primary":false,"verified":false}],` +
				`"logins":[{"provider":"github","handle":"jdoe-gh"},{"provider":"google-oauth2"}]}}`,
		},
		{
			name:  "read reply with the optional fields absent",
			value: UserAccountReadResponse{Success: true, Data: &UserAccount{Emails: []UserAccountEmail{}, Logins: []UserAccountLogin{}}},
			want:  `{"success":true,"data":{"emails":[],"logins":[]}}`,
		},
		{
			name:  "read failure",
			value: UserAccountReadResponse{Error: ErrUserNotFound},
			want:  `{"success":false,"error":"user not found"}`,
		},
		{
			name:  "search request",
			value: UserAccountSearchRequest{Query: "jo doe", Limit: 5},
			want:  `{"query":"jo doe","limit":5}`,
		},
		{
			name:  "search request without a limit",
			value: UserAccountSearchRequest{Query: "jo doe"},
			want:  `{"query":"jo doe"}`,
		},
		{
			name:  "search reply with matches",
			value: UserAccountSearchResponse{Success: true, Users: []UserAccountMatch{{Username: "jdoe", Name: "Jo Doe"}, {Username: "jroe"}}},
			want:  `{"success":true,"users":[{"username":"jdoe","name":"Jo Doe"},{"username":"jroe"}]}`,
		},
		{
			name:  "search reply with no match is an empty list",
			value: UserAccountSearchResponse{Success: true, Users: []UserAccountMatch{}},
			want:  `{"success":true,"users":[]}`,
		},
		{
			name:  "search failure has no users",
			value: UserAccountSearchResponse{Error: ErrUserAccountSearchUnavailable},
			want:  `{"success":false,"error":"user account search is unavailable"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestErrorStrings(t *testing.T) {
	for got, want := range map[string]string{
		ErrInvalidRequest:               "invalid request",
		ErrUserNotFound:                 "user not found",
		ErrUserAccountReadUnavailable:   "user account read is unavailable",
		ErrUserAccountSearchUnavailable: "user account search is unavailable",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// A consumer imports this package and pkg/constants, so neither may import
// anything outside the standard library. Test files are not part of what a
// consumer builds and are left out.
func TestConsumerPackagesImportOnlyTheStandardLibrary(t *testing.T) {
	for _, dir := range []string{".", filepath.Join("..", "constants")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}

		checked := 0
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			checked++
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					t.Fatalf("%s: import %s: %v", path, spec.Path.Value, err)
				}
				// A standard library path has no dot in its first element;
				// every module path has one.
				first, _, _ := strings.Cut(imported, "/")
				if strings.Contains(first, ".") {
					t.Errorf("%s imports %s, which is outside the standard library", path, imported)
				}
			}
		}
		if checked == 0 {
			t.Fatalf("no Go file was checked in %s", dir)
		}
	}
}
