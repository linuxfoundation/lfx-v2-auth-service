// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

// Command user-replica-backfill copies every Auth0 user into the user replica.
//
// It reads the users through the Management API and applies each one with the
// same code that applies events from the Auth0 event stream, so a user the
// stream has already replicated is only brought up to date, and a user the
// replica has never seen is inserted. By default a first insert publishes no
// identity events: the user's existing state is not a change.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0/holderwalk"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/postgres"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// errLimitReached stops the walk once -limit users have been visited.
var errLimitReached = errors.New("limit reached")

// applier is the part of the replica the backfill writes through.
type applier interface {
	Apply(ctx context.Context, change userreplica.Change) error
}

// tally counts what a run did.
type tally struct {
	Seen    int `json:"seen"`
	Applied int `json:"applied"`
	Failed  int `json:"failed"`
}

// backfill applies each user the walk yields. A user that cannot be applied
// is counted and logged, and the run continues.
func backfill(ctx context.Context, walk func(context.Context, func(json.RawMessage) error) error, a applier, silent, dryRun bool, limit int) (tally, error) {
	var t tally
	visit := func(raw json.RawMessage) {
		t.Seen++
		if dryRun {
			return
		}
		change := userreplica.Change{Kind: userreplica.KindUpsert, Record: raw, Silent: silent, KeepSameTime: true}
		if err := a.Apply(ctx, change); err != nil {
			t.Failed++
			var user struct {
				UserID string `json:"user_id"`
			}
			// A record without a readable ID is logged with an empty one.
			_ = json.Unmarshal(raw, &user)
			slog.WarnContext(ctx, "could not apply a user to the replica",
				"error", err,
				"user_id", redaction.Redact(user.UserID),
			)
			return
		}
		t.Applied++
	}
	err := walk(ctx, func(raw json.RawMessage) error {
		visit(raw)
		// Stop on the last wanted user rather than on the one after it, so the
		// walker does not go on to read pages the run will not use.
		if limit > 0 && t.Seen >= limit {
			return errLimitReached
		}
		return nil
	})
	if errors.Is(err, errLimitReached) {
		err = nil
	}
	return t, err
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	dryRun := flag.Bool("dry-run", true, "walk and count users only; write nothing to the replica")
	live := flag.Bool("live", false, "authorize writes to the replica (requires --dry-run=false)")
	silent := flag.Bool("silent", true, "publish no identity events for a user the replica has not seen")
	limit := flag.Int("limit", 0, "visit at most N users (0 = all)")
	query := flag.String("query", "", "Auth0 user search query narrowing the users (empty = all)")
	flag.Parse()

	if !*dryRun && !*live {
		slog.Error("writing to the replica requires --live")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	walker, err := newWalker(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "backfill setup failed", "error", err)
		return 2
	}

	var a applier
	if !*dryRun {
		dsn, err := postgres.DSNFromEnv()
		if err != nil {
			slog.ErrorContext(ctx, "database is not configured", "error", err)
			return 2
		}
		if err := postgres.Migrate(dsn); err != nil {
			slog.ErrorContext(ctx, "database migration failed", "error", err)
			return 2
		}
		pool, err := postgres.NewPool(ctx, dsn)
		if err != nil {
			slog.ErrorContext(ctx, "could not connect to the database", "error", err)
			return 2
		}
		defer pool.Close()
		a = userreplica.NewApplier(pool)
	}

	walk := func(ctx context.Context, visit func(json.RawMessage) error) error {
		return walker.WalkUsers(ctx, *query, "", visit)
	}
	result, err := backfill(ctx, walk, a, *silent, *dryRun, *limit)
	encoded, _ := json.Marshal(result)
	fmt.Println(string(encoded))
	if err != nil {
		slog.ErrorContext(ctx, "backfill did not finish", "error", err, "seen", result.Seen)
		return 1
	}
	if result.Failed > 0 {
		return 1
	}
	return 0
}

func newWalker(ctx context.Context) (*holderwalk.Walker, error) {
	tenant := os.Getenv(constants.Auth0TenantEnvKey)
	domain := os.Getenv(constants.Auth0DomainEnvKey)
	if domain == "" {
		if tenant == "" {
			return nil, fmt.Errorf("%s or %s must be set", constants.Auth0DomainEnvKey, constants.Auth0TenantEnvKey)
		}
		domain = fmt.Sprintf("%s.auth0.com", tenant)
	}
	tokens, err := auth0.NewM2MTokenManager(ctx, auth0.Config{Tenant: tenant, Domain: domain})
	if err != nil {
		return nil, fmt.Errorf("failed to create the Management API token manager: %w", err)
	}
	return &holderwalk.Walker{
		HTTPClient: httpclient.NewClient(httpclient.Config{Timeout: 30 * time.Second, MaxRetries: 0}),
		Domain:     domain,
		Tokens:     tokens,
	}, nil
}
