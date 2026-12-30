// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package userreplica

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	errs "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
)

func TestUnavailable(t *testing.T) {
	// A refused connection, as pgx reports it.
	_, refused := pgconn.Connect(context.Background(), "postgres://user@127.0.0.1:1/db?sslmode=disable&connect_timeout=1")

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"connection refused", refused, true},
		{"connection reset", &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}, true},
		{"connection closed mid-query", io.ErrUnexpectedEOF, true},
		{"timed out", context.DeadlineExceeded, true},
		{"server shutting down", &pgconn.PgError{Code: "57P01"}, true},
		{"too many connections", &pgconn.PgError{Code: "53300"}, true},
		{"demoted primary", &pgconn.PgError{Code: "25006"}, true},
		{"permission revoked", &pgconn.PgError{Code: "42501"}, true},
		{"deadlock", &pgconn.PgError{Code: "40P01"}, true},
		{"constraint violation", &pgconn.PgError{Code: "23514"}, false},
		{"invalid data", &pgconn.PgError{Code: "22P05"}, false},
		{"malformed server error", &pgconn.PgError{}, false},
		{"invalid record", errs.NewValidation("user record is not valid"), false},
		{"other failure", errors.New("read stored user record"), false},
	}
	for _, tt := range tests {
		if tt.err == nil {
			t.Fatalf("%s: no error to classify", tt.name)
		}
		if got := Unavailable(fmt.Errorf("write user: %w", tt.err)); got != tt.want {
			t.Errorf("%s: Unavailable = %v, want %v", tt.name, got, tt.want)
		}
	}
}
