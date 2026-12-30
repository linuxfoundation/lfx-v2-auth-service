// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	domainservice "github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
)

// okMessageHandler implements port.MessageHandler by answering "ok" from every
// method, so a test can tell a routed subject from an unknown one.
type okMessageHandler struct{}

func okReply() ([]byte, error) { return []byte("ok"), nil }

func (okMessageHandler) UpdateUser(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) SetPrimaryEmail(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) GetUserMetadata(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) GetUserEmails(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) ListIdentities(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) SearchUsers(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) GetUserAccount(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) SearchUserAccounts(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) NotifyUserMerge(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) EmailToUsername(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) EmailToSub(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) UsernameToSub(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) StartEmailLinking(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) VerifyEmailLinking(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) LinkIdentity(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) UnlinkIdentity(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) ChangePassword(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) SendResetPasswordLink(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) AddAlias(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

func (okMessageHandler) ImpersonateUser(context.Context, port.TransportMessenger) ([]byte, error) {
	return okReply()
}

// recordingMessenger is a message on a given subject that keeps what it was
// answered with.
type recordingMessenger struct {
	subject   string
	data      string
	responses []string
}

func (r *recordingMessenger) Subject() string { return r.subject }

func (r *recordingMessenger) Data() []byte { return []byte(r.data) }

func (r *recordingMessenger) Respond(data []byte) error {
	r.responses = append(r.responses, string(data))
	return nil
}

// A subject the service subscribes to and HandleMessage does not route is
// answered "unknown subject" to every caller.
func TestEverySubscribedSubjectHasAHandler(t *testing.T) {
	service := NewMessageHandlerService(okMessageHandler{})
	subscriptions := subjectSubscriptions(service)

	for subject, receive := range subscriptions {
		t.Run(subject, func(t *testing.T) {
			msg := &recordingMessenger{subject: subject}
			receive(context.Background(), msg)
			require.Equal(t, []string{"ok"}, msg.responses)
		})
	}

	require.Len(t, subscriptions, 20)
	require.Contains(t, subscriptions, constants.UserAccountReadSubject)
	require.Contains(t, subscriptions, constants.UserAccountSearchSubject)
}

// A subject HandleMessage routes and the service does not subscribe to never
// receives a message.
func TestEveryHandledSubjectIsSubscribed(t *testing.T) {
	service := NewMessageHandlerService(okMessageHandler{})
	subscriptions := subjectSubscriptions(service)

	for subject := range service.handlers() {
		require.Contains(t, subscriptions, subject)
	}
	require.Len(t, service.handlers(), len(subscriptions))
}

func TestUnknownSubjectStillAnswers(t *testing.T) {
	service := NewMessageHandlerService(okMessageHandler{})
	msg := &recordingMessenger{subject: "lfx.auth-service.nope"}

	service.HandleMessage(context.Background(), msg)

	require.Equal(t, []string{`{"error":"unknown subject"}`}, msg.responses)
}

// failingUserReader is a shared reader that fails the test if the account read
// reaches it.
type failingUserReader struct{ t *testing.T }

func (f failingUserReader) GetUser(context.Context, *model.User) (*model.User, error) {
	f.t.Error("the shared reader must not serve the account read")
	return nil, errors.New("unexpected GetUser call")
}

func (f failingUserReader) SearchUser(context.Context, *model.User, string) (*model.User, error) {
	f.t.Error("the shared reader must not serve the account read")
	return nil, errors.New("unexpected SearchUser call")
}

func (f failingUserReader) MetadataLookup(context.Context, string, ...string) (*model.User, error) {
	f.t.Error("the account lookup must not look a token up")
	return nil, errors.New("unexpected MetadataLookup call")
}

// The account lookup is no condition of start-up. When it could not be built,
// its two subjects reply unavailable, and the account read does not fall back
// to the shared reader.
func TestUserAccountLookupOptions_Unavailable(t *testing.T) {
	opts := userAccountLookupOptions(context.Background(), nil, nil, errors.New("failed to create M2M token manager"))
	handler := domainservice.NewMessageHandlerOrchestrator(append(opts,
		domainservice.WithUserReaderForMessageHandler(failingUserReader{t: t}))...)

	for _, body := range []string{`{"user_id":"auth0|jdoe"}`, `{"username":"jdoe"}`} {
		msg := &recordingMessenger{subject: constants.UserAccountReadSubject, data: body}
		reply, err := handler.GetUserAccount(context.Background(), msg)
		require.NoError(t, err)
		require.Equal(t, `{"success":false,"error":"user account read is unavailable"}`, string(reply))
	}

	msg := &recordingMessenger{subject: constants.UserAccountSearchSubject, data: `{"query":"jo doe"}`}
	reply, err := handler.SearchUserAccounts(context.Background(), msg)
	require.NoError(t, err)
	require.Equal(t, `{"success":false,"error":"user account search is unavailable"}`, string(reply))
}
