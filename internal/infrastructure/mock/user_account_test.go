// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package mock

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
)

// subjectMessage is a request on a subject of the service.
type subjectMessage struct{ subject, data string }

func (m subjectMessage) Subject() string      { return m.subject }
func (m subjectMessage) Data() []byte         { return []byte(m.data) }
func (m subjectMessage) Respond([]byte) error { return nil }

// With the mock backend, the account read returns the organization, the job
// title and the country user_metadata.read returns for the same account, and
// no other profile field of a record that holds them all.
func TestUserAccountRead_ProfileFields(t *testing.T) {
	ctx := context.Background()
	handler := service.NewMessageHandlerOrchestrator(service.WithUserReaderForMessageHandler(NewUserReaderWriter(ctx)))

	metadataReply, err := handler.GetUserMetadata(ctx, subjectMessage{constants.UserMetadataReadSubject, "auth0|zephyr001"})
	require.NoError(t, err)
	var metadata struct {
		Success bool              `json:"success"`
		Data    map[string]string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(metadataReply, &metadata))
	require.True(t, metadata.Success, "reply: %s", metadataReply)
	// The record holds more of the profile than the account read returns.
	for _, key := range []string{"organization", "job_title", "country", "city", "address", "phone_number"} {
		require.NotEmpty(t, metadata.Data[key], key)
	}

	for _, body := range []string{`{"user_id":"auth0|zephyr001"}`, `{"username":"zephyr.stormwind"}`} {
		t.Run(body, func(t *testing.T) {
			reply, err := handler.GetUserAccount(ctx, subjectMessage{constants.UserAccountReadSubject, body})
			require.NoError(t, err)
			var account struct {
				Success bool                       `json:"success"`
				Data    map[string]json.RawMessage `json:"data"`
			}
			require.NoError(t, json.Unmarshal(reply, &account))
			require.True(t, account.Success, "reply: %s", reply)

			for _, key := range []string{"organization", "job_title", "country"} {
				want, err := json.Marshal(metadata.Data[key])
				require.NoError(t, err)
				require.JSONEq(t, string(want), string(account.Data[key]), key)
			}
			allowed := []string{"username", "name", "organization", "job_title", "country", "blocked", "emails", "logins"}
			for key := range account.Data {
				require.Contains(t, allowed, key)
			}
		})
	}
}
