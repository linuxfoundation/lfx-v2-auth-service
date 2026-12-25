// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"fmt"

	authservice "github.com/linuxfoundation/lfx-v2-auth-service/gen/auth_service"
)

// authService answers the health checks. The dependencies are functions because
// the health server starts before startup has connected to either of them.
type authService struct {
	natsReady    func(context.Context) error
	replicaReady func(context.Context) error
}

// Livez implements the liveness check endpoint
func (s *authService) Livez(ctx context.Context) ([]byte, error) {
	// Liveness check - should always return OK unless the service is completely dead
	return []byte("OK"), nil
}

// Readyz implements the readiness check endpoint
func (s *authService) Readyz(ctx context.Context) ([]byte, error) {
	// Every request arrives over NATS, so the service cannot serve without it.
	if err := s.natsReady(ctx); err != nil {
		return nil, fmt.Errorf("NATS not ready: %w", err)
	}

	if err := s.replicaReady(ctx); err != nil {
		return nil, fmt.Errorf("database not ready: %w", err)
	}

	return []byte("OK"), nil
}

// NewAuthService creates a new auth service
func NewAuthService() authservice.Service {
	return &authService{
		natsReady:    natsReady,
		replicaReady: replicaReady,
	}
}
