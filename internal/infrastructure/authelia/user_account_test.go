// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package authelia

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/converters"
)

// subjectMessage is a request on a subject of the service.
type subjectMessage struct{ subject, data string }

func (m subjectMessage) Subject() string      { return m.subject }
func (m subjectMessage) Data() []byte         { return []byte(m.data) }
func (m subjectMessage) Respond([]byte) error { return nil }

// With the Authelia backend, the account read returns the organization, the
// job title and the country user_metadata.read returns for the same account,
// no other profile field, and logs none of the three, with logging at debug.
func TestUserAccountRead_ProfileFields(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const sub = "11111111-2222-4333-8444-555555555555"
	ctx := context.Background()
	record := &AutheliaUser{User: &model.User{
		Sub:          sub,
		Username:     "jdoe",
		PrimaryEmail: "jdoe@example.test",
		UserMetadata: &model.UserMetadata{
			Name:         converters.StringPtr("Jo Doe"),
			Organization: converters.StringPtr("organization-marker"),
			JobTitle:     converters.StringPtr("title-marker"),
			Country:      converters.StringPtr("country-marker"),
			City:         converters.StringPtr("city-marker"),
			Address:      converters.StringPtr("address-marker"),
			PhoneNumber:  converters.StringPtr("phone-marker"),
		},
	}}
	storage := &mockStorageReaderWriter{}
	storage.users = map[string]*AutheliaUser{
		"jdoe": record,
		storage.BuildLookupKey(ctx, "sub", (&model.User{Sub: sub}).BuildSubIndexKey(ctx)): record,
	}
	handler := service.NewMessageHandlerOrchestrator(service.WithUserReaderForMessageHandler(&userReaderWriter{storage: storage}))

	metadataReply, err := handler.GetUserMetadata(ctx, subjectMessage{constants.UserMetadataReadSubject, "jdoe"})
	require.NoError(t, err)
	var metadata struct {
		Success bool              `json:"success"`
		Data    map[string]string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(metadataReply, &metadata))
	require.True(t, metadata.Success, "reply: %s", metadataReply)
	require.Equal(t, "organization-marker", metadata.Data["organization"])
	require.Equal(t, "title-marker", metadata.Data["job_title"])
	require.Equal(t, "country-marker", metadata.Data["country"])

	for _, body := range []string{`{"user_id":"` + sub + `"}`, `{"username":"jdoe"}`} {
		t.Run(body, func(t *testing.T) {
			reply, err := handler.GetUserAccount(ctx, subjectMessage{constants.UserAccountReadSubject, body})
			require.NoError(t, err)

			require.JSONEq(t, `{"success":true,"data":{"username":"jdoe","name":"Jo Doe",`+
				`"organization":"organization-marker","job_title":"title-marker","country":"country-marker",`+
				`"emails":[{"email":"jdoe@example.test","primary":true,"verified":false}],"logins":[]}}`, string(reply))
		})
	}

	got := logs.String()
	require.Contains(t, got, `"msg":"user account read","by":"username","outcome":"found"`)
	for _, absent := range []string{"organization-marker", "title-marker", "country-marker"} {
		require.NotContains(t, got, absent)
	}
}
