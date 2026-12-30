// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
)

// credentialKeys are the identity fields that carry provider credentials. They
// are removed before a record is stored.
var credentialKeys = []string{"access_token", "refresh_token", "access_token_secret"}

// profileKeys are the user_metadata fields whose change is reported as
// profile_updated: the profile the service itself writes (auth0.Auth0UserMetadata).
// Root fields such as picture and nickname are not listed, because Auth0
// rewrites them from the linked provider on sign-in.
var profileKeys = []string{
	"name", "family_name", "given_name", "picture", "job_title", "organization",
	"organization_domain", "country", "state_province", "city", "address",
	"postal_code", "phone_number", "t_shirt_size", "bio", "skills", "zoneinfo",
}

// snapshot is the part of an Auth0 user record that identity events are
// derived from.
type snapshot struct {
	Sub           string
	Username      string
	UpdatedAt     time.Time
	anyBase       bool
	DeletedAt     time.Time
	Email         string
	EmailVerified bool
	Identities    []identity
	Profile       map[string]string
	// MeetingEmail is the user_metadata meeting_email as stored, which the
	// user can write.
	MeetingEmail string
}

type identity struct {
	Provider   string
	Connection string
	ID         string
	// Email and EmailVerified are set for email identities only.
	Email         string
	EmailVerified bool
}

type rawUser struct {
	UserID        string         `json:"user_id"`
	Username      string         `json:"username"`
	UpdatedAt     string         `json:"updated_at"`
	DeletedAt     string         `json:"deleted_at"`
	Email         string         `json:"email"`
	EmailVerified flag           `json:"email_verified"`
	Identities    []rawIdentity  `json:"identities"`
	UserMetadata  map[string]any `json:"user_metadata"`
}

type rawIdentity struct {
	Provider   string `json:"provider"`
	Connection string `json:"connection"`
	UserID     any    `json:"user_id"`
	// ProfileData is decoded for email identities only. Other providers fill it
	// with whatever they report, which must not reject the user.
	ProfileData json.RawMessage `json:"profileData"`
}

type rawEmailProfile struct {
	Email         string `json:"email"`
	EmailVerified flag   `json:"email_verified"`
}

// flag is a boolean that Auth0 can also report as a string.
type flag bool

// UnmarshalJSON accepts a boolean, its string form, or null, which is false.
func (f *flag) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch v := value.(type) {
	case nil:
		*f = false
	case bool:
		*f = flag(v)
	case string:
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("flag is not a boolean: %w", err)
		}
		*f = flag(parsed)
	default:
		return fmt.Errorf("flag has unexpected type %T", value)
	}
	return nil
}

// decodeNumbers decodes JSON keeping numbers exact. Without it a numeric
// provider ID above 2^53 is rounded, and a float renders in exponent form.
func decodeNumbers(record json.RawMessage, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(record))
	decoder.UseNumber()
	return decoder.Decode(into)
}

// stripNUL removes NUL characters from the strings of a record. JSON can carry
// one as \u0000, but Postgres refuses it in jsonb, so a user with one could
// never be stored.
func stripNUL(record json.RawMessage) (json.RawMessage, error) {
	if !bytes.Contains(record, []byte(`\u0000`)) {
		return record, nil
	}
	var value any
	if err := decodeNumbers(record, &value); err != nil {
		return nil, fmt.Errorf("decode user record: %w", err)
	}
	out, err := json.Marshal(withoutNUL(value))
	if err != nil {
		return nil, fmt.Errorf("encode user record: %w", err)
	}
	return out, nil
}

// withoutNUL returns a decoded JSON value with NUL removed from its strings and
// keys. Of the keys that are only distinct because of a NUL, one is kept: the
// key without a NUL, or else the first in sorted order, so that the same record
// always gives the same result.
func withoutNUL(value any) any {
	switch v := value.(type) {
	case string:
		return strings.ReplaceAll(v, "\x00", "")
	case []any:
		for i, item := range v {
			v[i] = withoutNUL(item)
		}
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			clean := strings.ReplaceAll(key, "\x00", "")
			_, exact := v[clean]
			_, taken := out[clean]
			if clean != key && (exact || taken) {
				continue
			}
			out[clean] = withoutNUL(v[key])
		}
		return out
	default:
		return value
	}
}

// sanitize removes provider credentials from a user record, stores every
// identity's user_id as a string and the email flags as booleans, and returns
// the JSON to store. Providers differ on the type of the ID (GitHub reports a
// number, Google a string), and the replica's identity index matches on the
// string form. The verified-email index only counts a flag that is a boolean.
func sanitize(record json.RawMessage) (json.RawMessage, error) {
	var user map[string]any
	if err := decodeNumbers(record, &user); err != nil {
		return nil, fmt.Errorf("decode user record: %w", err)
	}
	storeFlagAsBool(user)
	for _, profile := range emailProfiles(user) {
		storeFlagAsBool(profile)
	}
	if identities, ok := user["identities"].([]any); ok {
		for _, item := range identities {
			if entry, ok := item.(map[string]any); ok {
				for _, key := range credentialKeys {
					delete(entry, key)
				}
				if id, ok := entry["user_id"]; ok {
					entry["user_id"] = identityID(id)
				}
			}
		}
	}
	out, err := json.Marshal(user)
	if err != nil {
		return nil, fmt.Errorf("encode user record: %w", err)
	}
	return out, nil
}

// storeFlagAsBool replaces an email_verified reported as a string.
func storeFlagAsBool(record map[string]any) {
	value, ok := record["email_verified"].(string)
	if !ok {
		return
	}
	if parsed, err := strconv.ParseBool(value); err == nil {
		record["email_verified"] = parsed
	}
}

// identityID returns an identity's user_id in its string form, empty when the
// provider gave none.
func identityID(id any) string {
	if id == nil {
		return ""
	}
	return fmt.Sprint(id)
}

// eventFields are the root fields of a user record that identity events are
// derived from.
var eventFields = []string{"username", "email", "email_verified", "user_metadata", "identities"}

// emailFields are the profileData fields of an email identity that identity
// events are derived from.
var emailFields = []string{"email", "email_verified"}

// omitsFields reports whether the incoming record may have left out a field
// that identity events are derived from. For a stored user, or a stored email
// identity, that is a field the stored record holds a value for. For one seen
// for the first time (a nil stored record) nothing tells an omitted field from
// one the user does not have, so any absent field counts. A field that is
// present but empty was cleared, and is not omitted.
func omitsFields(stored, incoming json.RawMessage) (bool, error) {
	var old, updated map[string]any
	if err := decodeNumbers(incoming, &updated); err != nil {
		return false, fmt.Errorf("decode user record: %w", err)
	}
	if len(stored) == 0 {
		if lacks(updated, eventFields...) {
			return true, nil
		}
	} else {
		if err := decodeNumbers(stored, &old); err != nil {
			return false, fmt.Errorf("decode stored user record: %w", err)
		}
		if omits(old, updated, eventFields...) {
			return true, nil
		}
	}

	// Only email identities have a profile that events are derived from. One
	// that is missing from the incoming list was unlinked. One stored without a
	// profile has none in Auth0 either, and is not read again on every event.
	profiles := emailProfiles(old)
	for id, profile := range emailProfiles(updated) {
		known, ok := profiles[id]
		if !ok && lacks(profile, emailFields...) || omits(known, profile, emailFields...) {
			return true, nil
		}
	}
	return false, nil
}

// lacks reports whether the record has no entry for one of the keys.
func lacks(record map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := record[key]; !ok {
			return true
		}
	}
	return false
}

// omits reports whether updated lacks one of the keys that old holds a value for.
func omits(old, updated map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := updated[key]; !ok && holdsValue(old[key]) {
			return true
		}
	}
	return false
}

// holdsValue reports whether a decoded JSON value is anything but empty.
func holdsValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case map[string]any:
		return len(v) > 0
	case []any:
		return len(v) > 0
	default:
		return true
	}
}

// emailProfiles returns the profileData of a record's email identities, keyed
// by identity ID. An identity without one has a nil profile.
func emailProfiles(user map[string]any) map[string]map[string]any {
	profiles := map[string]map[string]any{}
	identities, _ := user["identities"].([]any)
	for _, item := range identities {
		entry, _ := item.(map[string]any)
		if entry["connection"] != constants.EmailConnection {
			continue
		}
		profile, _ := entry["profileData"].(map[string]any)
		profiles[identityID(entry["user_id"])] = profile
	}
	return profiles
}

// parseSnapshot reads a stored or incoming user record. A nil record yields
// the empty user.
func parseSnapshot(record json.RawMessage) (snapshot, error) {
	snap := snapshot{Profile: map[string]string{}}
	if len(record) == 0 {
		return snap, nil
	}

	var user rawUser
	if err := decodeNumbers(record, &user); err != nil {
		return snap, fmt.Errorf("decode user record: %w", err)
	}

	snap.Sub = user.UserID
	snap.Username = user.Username
	snap.Email = strings.TrimSpace(user.Email)
	snap.EmailVerified = bool(user.EmailVerified)
	snap.UpdatedAt = parseTime(user.UpdatedAt)
	snap.DeletedAt = parseTime(user.DeletedAt)

	for _, raw := range user.Identities {
		item := identity{
			Provider:   raw.Provider,
			Connection: raw.Connection,
			ID:         identityID(raw.UserID),
		}
		if raw.Connection == constants.EmailConnection && len(raw.ProfileData) > 0 {
			var profile rawEmailProfile
			if err := json.Unmarshal(raw.ProfileData, &profile); err != nil {
				return snap, fmt.Errorf("decode email identity profile: %w", err)
			}
			item.Email = strings.TrimSpace(profile.Email)
			item.EmailVerified = bool(profile.EmailVerified)
		}
		snap.Identities = append(snap.Identities, item)
	}

	if value, ok := user.UserMetadata["meeting_email"].(string); ok {
		snap.MeetingEmail = strings.TrimSpace(value)
	}

	for _, key := range profileKeys {
		value, ok := user.UserMetadata[key]
		if !ok {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			continue
		}
		snap.Profile[key] = string(encoded)
	}
	return snap, nil
}

// parseDeletion reads the fields a deletion needs: who was deleted and when.
// Nothing else is read, because a field that cannot be used must not keep a
// deleted user's data in the replica.
func parseDeletion(record json.RawMessage) (snapshot, error) {
	var user map[string]any
	if err := decodeNumbers(record, &user); err != nil {
		return snapshot{}, fmt.Errorf("decode user record: %w", err)
	}
	text := func(key string) string {
		value, _ := user[key].(string)
		return value
	}
	return snapshot{
		Sub:       text("user_id"),
		Username:  text("username"),
		DeletedAt: parseTime(text("deleted_at")),
	}, nil
}

func parseTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

// authSubPrefix is the prefix of the subject of an account on the Auth0
// database connection, which is the base account of an LF user.
const authSubPrefix = "auth0|"

// isBaseAccount reports whether the record is an account on the database
// connection. Its subject is an Auth0 identifier for REST operations; the
// LFID is the record's root username and is never read from the subject or
// from an identity's user_id.
func (s snapshot) isBaseAccount() bool {
	return s.anyBase || strings.HasPrefix(s.Sub, authSubPrefix)
}

// hasLFID reports whether the record is a base account with an LFID. Records
// that are not, such as an orphaned social or passwordless account, are
// replicated but never produce events.
func (s snapshot) hasLFID() bool {
	return s.isBaseAccount() && s.Username != ""
}

// missingLFID reports a base account that has no username, which is bad data.
func (s snapshot) missingLFID() bool {
	return s.isBaseAccount() && s.Username == ""
}

// verifiedEmails returns the verified addresses, keyed by lower-case address
// and mapped to the address as stored.
func (s snapshot) verifiedEmails() map[string]string {
	emails := map[string]string{}
	if s.EmailVerified && s.Email != "" {
		emails[strings.ToLower(s.Email)] = s.Email
	}
	for _, item := range s.Identities {
		if item.Connection == constants.EmailConnection && item.EmailVerified && item.Email != "" {
			emails[strings.ToLower(item.Email)] = item.Email
		}
	}
	return emails
}

// meetingEmail returns the meeting email when it matches a verified address of
// the account, and the empty string otherwise. Users can write user_metadata,
// so the stored value is not trusted on its own.
func (s snapshot) meetingEmail() string {
	if s.MeetingEmail == "" {
		return ""
	}
	if verified, ok := s.verifiedEmails()[strings.ToLower(s.MeetingEmail)]; ok {
		return verified
	}
	return ""
}

// primaryEmail returns the primary address when it is verified, and the empty
// string otherwise. The primary is verified when the record says so or when an
// email-connection identity for the same address is verified.
func (s snapshot) primaryEmail() string {
	if s.Email == "" {
		return ""
	}
	if s.EmailVerified {
		return s.Email
	}
	for _, item := range s.Identities {
		if item.Connection == constants.EmailConnection && item.EmailVerified && strings.EqualFold(item.Email, s.Email) {
			return s.Email
		}
	}
	return ""
}

// linkedIdentities returns the sign-in identities that are announced as
// linked or unlinked, keyed by connection and ID. The database connection is
// the account itself and the email connection is covered by the email events.
func (s snapshot) linkedIdentities() map[string]identity {
	linked := map[string]identity{}
	for _, item := range s.Identities {
		if item.Connection == constants.DatabaseConnection || item.Connection == constants.EmailConnection {
			continue
		}
		linked[item.Connection+"\x00"+item.ID] = item
	}
	return linked
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
