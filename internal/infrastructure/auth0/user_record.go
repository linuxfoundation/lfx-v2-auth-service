// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package auth0

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// UserRecordReader reads whole Auth0 user records for the user replica.
type UserRecordReader struct {
	httpClient *httpclient.Client
	config     Config
}

// NewUserRecordReader creates a UserRecordReader.
func NewUserRecordReader(httpConfig httpclient.Config, auth0Config Config) (*UserRecordReader, error) {
	if auth0Config.M2MTokenManager == nil {
		return nil, errors.NewUnexpected("M2M token manager is required")
	}
	if strings.TrimSpace(auth0Config.Domain) == "" {
		return nil, errors.NewUnexpected("Auth0 domain is required")
	}
	return &UserRecordReader{httpClient: httpclient.NewClient(httpConfig), config: auth0Config}, nil
}

// ReadUserRecord returns the user's record as the Management API returns it,
// with every field the user has. It can carry identity provider credentials,
// which the replica removes before storing it.
//
// A ServiceUnavailable error means the same read can succeed later: Auth0 could
// not serve it, or refused this service's credential, which says nothing about
// the user. Any other failure is about the request itself.
func (r *UserRecordReader) ReadUserRecord(ctx context.Context, userID string) (json.RawMessage, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, errors.NewValidation("user_id is required")
	}
	token, err := r.config.M2MTokenManager.GetToken(ctx)
	if err != nil {
		return nil, errors.NewServiceUnavailable("failed to get M2M token to read user", err)
	}

	request := httpclient.NewAPIRequest(
		r.httpClient,
		httpclient.WithMethod(http.MethodGet),
		httpclient.WithURL(fmt.Sprintf("https://%s/api/v2/users/%s", r.config.Domain, url.PathEscape(userID))),
		httpclient.WithToken(token),
		httpclient.WithDescription("read user for the user replica"),
	)

	var record json.RawMessage
	statusCode, errCall := request.Call(ctx, &record)
	if errCall != nil {
		switch statusCode {
		case http.StatusNotFound:
			return nil, errors.NewNotFound("user not found")
		case http.StatusTooManyRequests:
			return nil, managementRateLimited(ctx, "user read", errCall)
		}
		slog.ErrorContext(ctx, "failed to read user for the user replica",
			"error", httpclient.SanitizeError(errCall),
			"status_code", statusCode,
			"user_id", redaction.Redact(userID),
		)
		switch {
		case statusCode == http.StatusUnauthorized, statusCode == http.StatusForbidden:
			// A rejected token or a missing read:users grant fails every read
			// until it is restored.
			return nil, errors.NewServiceUnavailable("Auth0 refused the credential that reads users", errCall)
		case statusCode < 0, statusCode == http.StatusRequestTimeout, statusCode >= http.StatusInternalServerError:
			// A negative status means no usable response arrived.
			return nil, errors.NewServiceUnavailable("Auth0 could not serve the user", errCall)
		}
		return nil, errors.NewUnexpected("failed to read user", errCall)
	}
	return record, nil
}
