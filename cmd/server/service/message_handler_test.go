// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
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
	responses []string
}

func (r *recordingMessenger) Subject() string { return r.subject }

func (r *recordingMessenger) Data() []byte { return nil }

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

	require.Len(t, subscriptions, 19)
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
