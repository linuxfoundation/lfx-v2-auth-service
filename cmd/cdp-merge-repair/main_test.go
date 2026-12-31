// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0/holderwalk"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/cdp"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/mergerepair"
	lferrors "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errCASConflict = errors.New("stored cdp_uuid changed since classification")

type stubCDPClient struct {
	resolveCalls int
	listCalls    int
	resolveFn    func(ctx context.Context, lfid, email string) (cdp.ResolveResult, error)
	listFn       func(ctx context.Context, memberID string) ([]cdp.MemberIdentity, error)
}

func (s *stubCDPClient) Resolve(ctx context.Context, lfid, email string) (cdp.ResolveResult, error) {
	s.resolveCalls++
	if s.resolveFn != nil {
		return s.resolveFn(ctx, lfid, email)
	}
	return cdp.ResolveResult{}, errors.New("no resolve stub")
}

func (s *stubCDPClient) ListIdentities(ctx context.Context, memberID string) ([]cdp.MemberIdentity, error) {
	s.listCalls++
	if s.listFn != nil {
		return s.listFn(ctx, memberID)
	}
	return nil, errors.New("no list stub")
}

func (s *stubCDPClient) CreateMember(_ context.Context, _ string, _ cdp.Identity) (cdp.CreateResult, error) {
	panic("merge-repair never creates members")
}

func (s *stubCDPClient) AttachIdentity(_ context.Context, _ string, _ cdp.Identity) (cdp.AttachResult, error) {
	panic("merge-repair never attaches identities")
}

type stubWriter struct {
	calls   int
	userIDs []string
	froms   []string
	records []port.CDPMetadata
	err     error
}

func (s *stubWriter) WriteCDPMetadataRepair(_ context.Context, userID, from string, record port.CDPMetadata) error {
	s.calls++
	s.userIDs = append(s.userIDs, userID)
	s.froms = append(s.froms, from)
	s.records = append(s.records, record)
	return s.err
}

// rateLimitedWriter fails the first len(errs) writes with errs, then succeeds.
type rateLimitedWriter struct {
	calls int
	errs  []error
}

func (s *rateLimitedWriter) WriteCDPMetadataRepair(_ context.Context, _, _ string, _ port.CDPMetadata) error {
	s.calls++
	if len(s.errs) > 0 {
		err := s.errs[0]
		s.errs = s.errs[1:]
		return err
	}
	return nil
}

func throttled(errs ...error) *rateLimitedWriter {
	return &rateLimitedWriter{errs: errs}
}

func throttledWrite() error {
	return lferrors.NewRateLimited("Auth0 app_metadata repair was rate limited", time.Millisecond)
}

func liveRepairClient() *stubCDPClient {
	return &stubCDPClient{
		listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
			if memberID == "uuid-stale" {
				return nil, cdp.ErrMemberNotFound
			}
			return []cdp.MemberIdentity{lfid("psmith")}, nil
		},
		resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
			return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
		},
	}
}

func lfid(username string) cdp.MemberIdentity {
	return cdp.MemberIdentity{Platform: "lfid", Type: "username", Value: username, Verified: true}
}

func repairUser() holderUser {
	return holderUser{
		UserID:        "auth0|1",
		Username:      "psmith",
		Email:         "p@example.org",
		EmailVerified: true,
		StoredUUID:    "uuid-stale",
	}
}

func TestProcessUser(t *testing.T) {
	ctx := context.Background()
	pace := holderwalk.NewLimiter(6000)

	t.Run("dry-run repair classifies without writing", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return nil, cdp.ErrMemberNotFound
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, lfid, email string) (cdp.ResolveResult, error) {
				assert.Equal(t, "p@example.org", email)
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{}
		verdict, to, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict)
		assert.Equal(t, "uuid-fresh", to)
		assert.Zero(t, writer.calls, "dry-run never writes")
	})

	t.Run("live repair CAS-writes from the stored UUID", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return nil, cdp.ErrMemberNotFound
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{}
		verdict, _, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict)
		require.Len(t, writer.records, 1)
		assert.Equal(t, "uuid-stale", writer.froms[0])
		assert.Equal(t, "uuid-fresh", writer.records[0].UUID)
		assert.Equal(t, "merge-repair", writer.records[0].Source)
	})

	t.Run("writer CAS conflict is an error, not a skip", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return nil, cdp.ErrMemberNotFound
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{err: errCASConflict}
		verdict, _, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.Error(t, err)
		assert.Equal(t, mergerepair.VerdictError, verdict)
		assert.Equal(t, 1, writer.calls, "the verdict must come from the writer refusing, not from a stubbed transport error")
	})
	t.Run("transient Auth0 throttling waits and retries the write", func(t *testing.T) {
		writer := throttled(throttledWrite(), throttledWrite())
		verdict, _, err := processUser(ctx, liveRepairClient(), writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict)
		assert.Equal(t, 3, writer.calls)
	})

	t.Run("a throttled-out write is an error after bounded waits", func(t *testing.T) {
		writer := throttled(throttledWrite(), throttledWrite(), throttledWrite(), throttledWrite(), throttledWrite(), throttledWrite())
		verdict, _, err := processUser(ctx, liveRepairClient(), writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.Error(t, err)
		assert.Equal(t, mergerepair.VerdictError, verdict)
		assert.Equal(t, auth0WriteMaxAttempts, writer.calls)
	})

	t.Run("live refusal writes nothing", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
				return nil, cdp.ErrMemberNotFound
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{}
		alias := repairUser()
		alias.Username = "kmaida"
		verdict, _, err := processUser(ctx, &aliasTargetClient{stubCDPClient: client}, writer, pace,
			repairFlags{dryRun: false, live: true}, alias)
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictTargetHoldsAlias, verdict)
		assert.Zero(t, writer.calls)
	})

	t.Run("agreed stored member short-circuits before resolve", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
		}
		verdict, _, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictUnchangedAgrees, verdict)
		assert.Zero(t, client.resolveCalls, "no resolve call spent on an agreeing holder")
	})
	t.Run("stored unverified own LFID is not agreement", func(t *testing.T) {
		unverified := lfid("psmith")
		unverified.Verified = false
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return []cdp.MemberIdentity{unverified}, nil
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		verdict, to, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict, "resolve ignores unverified identities, so the row must reach the target guard")
		assert.Equal(t, "uuid-fresh", to)
	})

	t.Run("unverified email is not sent to resolve", func(t *testing.T) {
		user := repairUser()
		user.EmailVerified = false
		client := &stubCDPClient{
			listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
				return nil, cdp.ErrMemberNotFound
			},
			resolveFn: func(_ context.Context, _, email string) (cdp.ResolveResult, error) {
				assert.Empty(t, email)
				return cdp.ResolveResult{Outcome: cdp.OutcomeNoMatch}, nil
			},
		}
		verdict, _, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true}, user)
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictResolve404, verdict)
	})

	t.Run("a failed target identities read is an error, never a write", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return nil, cdp.ErrMemberNotFound
				}
				return nil, errors.New("cdp read failed")
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{}
		verdict, to, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.Error(t, err)
		assert.Equal(t, mergerepair.VerdictError, verdict)
		assert.Empty(t, to)
		assert.Zero(t, writer.calls, "nothing may be stored off a target that could not be read")
	})
}

// aliasTargetClient answers the target-identities read with own-plus-one.
type aliasTargetClient struct {
	*stubCDPClient
}

func (s *aliasTargetClient) ListIdentities(ctx context.Context, memberID string) ([]cdp.MemberIdentity, error) {
	s.listCalls++
	if memberID == "uuid-fresh" {
		return []cdp.MemberIdentity{lfid("kmaida"), lfid("kimmaida")}, nil
	}
	return nil, cdp.ErrMemberNotFound
}

func TestTallyRedactedKeepsIdentifiersOutOfLogs(t *testing.T) {
	out := tallyReport{
		Repairs: []repairRecord{{UserID: "auth0|johndoe123", Before: "d6f4a060-f818-4fab-bf36-73032634fe7c", After: "0a1b2c3d-4e5f-6789-abcd-ef0123456789"}},
		ErrorSamples: []checkError{
			{UserID: "auth0|janedoe456", Message: "boom"},
			{UserID: "auth0|janedoe456", Message: "stored member 5e6f7a8b-1c2d-4e3f-9a0b-1c2d3e4f5a6b moved"},
		},
		EnumerationWarnings: []checkError{{UserID: "google-oauth2|1234567890", Message: "malformed"}},
	}
	out.Counters.Add(mergerepair.VerdictRepaired)

	raw, err := json.Marshal(out.redacted())
	require.NoError(t, err)
	for _, secret := range []string{"johndoe123", "janedoe456", "1234567890", "d6f4a060-f818", "0a1b2c3d-4e5f", "5e6f7a8b-1c2d"} {
		assert.NotContains(t, string(raw), secret)
	}
	assert.Contains(t, string(raw), `"identifiers_redacted":true`)
	assert.Contains(t, string(raw), `"repaired":1`, "counters survive redaction")
	assert.Contains(t, string(raw), `"message":"boom"`, "diagnostics survive redaction")

	full, err := json.Marshal(out)
	require.NoError(t, err)
	assert.Contains(t, string(full), "auth0|johndoe123", "the --out copy stays actionable")
	assert.Contains(t, string(full), `"identifiers_redacted":false`)
}

func TestRunStdoutTallyRedactsIdentifiers(t *testing.T) {
	// One would-repair, one classification error, one malformed holder: every
	// slice that can carry an identifier is populated, then the run writes to
	// the stdout sink (no --out) and to a file, and the two are compared.
	ctx := context.Background()
	population := []holderUser{
		{UserID: "auth0|johndoe123", Username: "psmith", EmailVerified: true, StoredUUID: "d6f4a060-f818-4fab-bf36-73032634fe7c"},
		{UserID: "auth0|janedoe456", Username: "jdoe", EmailVerified: true, StoredUUID: "uuid-odd"},
	}
	newDeps := func(stdout io.Writer) repairDeps {
		return repairDeps{
			client: &stubCDPClient{
				listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
					if memberID == "0a1b2c3d-4e5f-6789-abcd-ef0123456789" {
						return []cdp.MemberIdentity{lfid("psmith")}, nil
					}
					return nil, cdp.ErrMemberNotFound
				},
				resolveFn: func(_ context.Context, lfid, _ string) (cdp.ResolveResult, error) {
					if lfid == "psmith" {
						return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "0a1b2c3d-4e5f-6789-abcd-ef0123456789"}, nil
					}
					return cdp.ResolveResult{Outcome: cdp.Outcome("unknown-outcome")}, nil
				},
			},
			writer: &stubWriter{},
			list: func(context.Context) ([]holderUser, []string, error) {
				return population, []string{"google-oauth2|1234567890"}, nil
			},
			stdout: stdout,
		}
	}

	var stdout bytes.Buffer
	code, err := run(ctx, newDeps(&stdout), repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc})
	require.NoError(t, err)
	assert.Equal(t, 1, code, "an error row and an enumeration warning are inconclusive")
	logged := stdout.String()
	for _, secret := range []string{"johndoe123", "janedoe456", "1234567890", "d6f4a060-f818", "0a1b2c3d-4e5f"} {
		assert.NotContains(t, logged, secret)
	}
	assert.Contains(t, logged, `"identifiers_redacted": true`)
	assert.Contains(t, logged, `"repaired": 1`, "counters survive redaction")
	assert.Contains(t, logged, `"errors": 1`)
	assert.Contains(t, logged, "unclassifiable holder", "diagnostics survive redaction")

	outPath := filepath.Join(t.TempDir(), "tally.json")
	_, err = run(ctx, newDeps(nil), repairOptions{ratePerMinute: 6000, dryRun: true, outPath: outPath, direction: directionAsc})
	require.NoError(t, err)
	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "auth0|johndoe123", "the --out copy stays actionable")
	assert.Contains(t, string(raw), "0a1b2c3d-4e5f-6789-abcd-ef0123456789")
	assert.Contains(t, string(raw), `"identifiers_redacted": false`)
}

func TestRunStdoutTallyRedactsTransportErrorURLs(t *testing.T) {
	// A CDP transport failure surfaces the *url.Error text, request URL and
	// stored member id included; the stdout tally must not carry that id.
	ctx := context.Background()
	const storedUUID = "d6f4a060-f818-4fab-bf36-73032634fe7c"
	population := []holderUser{
		{UserID: "auth0|johndoe123", Username: "psmith", EmailVerified: true, StoredUUID: storedUUID},
	}
	newDeps := func(stdout io.Writer) repairDeps {
		return repairDeps{
			client: &stubCDPClient{
				listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
					return nil, lferrors.NewUnexpected("CDP member identities list failed", lferrors.NewUnexpected("API request failed",
						fmt.Errorf("failed to make request: %w", &url.Error{
							Op:  "Get",
							URL: "https://cdp.example.com/v1/members/" + memberID + "/identities",
							Err: context.DeadlineExceeded,
						})))
				},
			},
			writer: &stubWriter{},
			list: func(context.Context) ([]holderUser, []string, error) {
				return population, nil, nil
			},
			stdout: stdout,
		}
	}

	var stdout bytes.Buffer
	code, err := run(ctx, newDeps(&stdout), repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc})
	require.NoError(t, err)
	assert.Equal(t, 1, code)
	logged := stdout.String()
	for _, secret := range []string{"johndoe123", storedUUID, "d6f4a060-f818"} {
		assert.NotContains(t, logged, secret)
	}
	assert.Contains(t, logged, `"errors": 1`)
	assert.Contains(t, logged, "deadline exceeded", "diagnostics survive redaction")

	outPath := filepath.Join(t.TempDir(), "tally.json")
	_, err = run(ctx, newDeps(nil), repairOptions{ratePerMinute: 6000, dryRun: true, outPath: outPath, direction: directionAsc})
	require.NoError(t, err)
	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Contains(t, string(raw), storedUUID, "the --out copy stays actionable")
}

func TestRunEnumerationFailureStillEmitsATally(t *testing.T) {
	ctx := context.Background()
	var stdout bytes.Buffer
	deps := repairDeps{
		client: &stubCDPClient{},
		writer: &stubWriter{},
		list: func(context.Context) ([]holderUser, []string, error) {
			return nil, nil, errors.New("management walk failed")
		},
		stdout: &stdout,
	}
	code, err := run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc})
	require.Error(t, err)
	assert.Equal(t, 1, code)
	var out tallyReport
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "an enumeration failure must still leave the JSON artifact on the sink")
	assert.False(t, out.Run.WalkComplete)
	assert.Zero(t, out.Counters.Examined, "nobody was examined, so no counter may claim otherwise")
	assert.Equal(t, "dry-run", out.Run.Mode)
	require.Len(t, out.EnumerationWarnings, 1, "the tally must name the cause, not just report incompleteness")
	assert.Contains(t, out.EnumerationWarnings[0].Message, "management walk failed")
	assert.Empty(t, out.EnumerationWarnings[0].UserID)
}

// errWriter is a stdout sink that always fails, for the sink-error path.
type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

func TestRunEnumerationFailureSurfacesSinkError(t *testing.T) {
	ctx := context.Background()
	deps := repairDeps{
		client: &stubCDPClient{},
		writer: &stubWriter{},
		list: func(context.Context) ([]holderUser, []string, error) {
			return nil, nil, errors.New("management walk failed")
		},
		stdout: errWriter{err: errors.New("stdout closed")},
	}
	code, err := run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc})
	require.Error(t, err)
	assert.Equal(t, 1, code)
	assert.Contains(t, err.Error(), "management walk failed", "the walk error must survive the join")
	assert.Contains(t, err.Error(), "stdout closed", "a lost artifact must be visible, not just logged")
}

func TestRunTerminationSummarySurvivesAClosedSink(t *testing.T) {
	// The two nets must be independent: a closed stdout (or unwritable --out)
	// loses the contract tally, but the termination summary is exactly the
	// recovery path for that case and must still be written — on both the
	// enumeration-failure exit and the normal exit. The sink error stays the
	// returned error either way.
	termPath := filepath.Join(t.TempDir(), "termination-log")
	require.NoError(t, os.WriteFile(termPath, nil, 0o644))
	closed := errWriter{err: errors.New("stdout closed")}

	deps := repairDeps{client: &stubCDPClient{}, writer: &stubWriter{}, stdout: closed,
		list: func(context.Context) ([]holderUser, []string, error) {
			return nil, nil, errors.New("management walk failed")
		}}
	code, err := run(context.Background(), deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc, terminationPath: termPath})
	require.Error(t, err)
	assert.Equal(t, 1, code)
	raw, rerr := os.ReadFile(termPath)
	require.NoError(t, rerr)
	assert.Contains(t, string(raw), `"walk_complete":false`, "failure summary written despite the closed sink")

	require.NoError(t, os.WriteFile(termPath, nil, 0o644))
	client := &stubCDPClient{listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
		return []cdp.MemberIdentity{lfid("alice")}, nil
	}}
	deps = repairDeps{client: client, writer: &stubWriter{}, stdout: closed,
		list: func(context.Context) ([]holderUser, []string, error) {
			return []holderUser{{UserID: "auth0|1", Username: "alice", EmailVerified: true, StoredUUID: "uuid-a"}}, nil, nil
		}}
	code, err = run(context.Background(), deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc, terminationPath: termPath})
	require.Error(t, err)
	assert.Equal(t, 1, code, "a lost contract tally is still a failed run")
	assert.Contains(t, err.Error(), "stdout closed")
	raw, rerr = os.ReadFile(termPath)
	require.NoError(t, rerr)
	assert.Contains(t, string(raw), `"examined":1`, "completion summary written despite the closed sink")
	assert.Contains(t, string(raw), `"walk_complete":true`)
}
func TestExitCode(t *testing.T) {
	t.Run("clean run exits 0, including dry-run would-repairs", func(t *testing.T) {
		out := tallyReport{}
		out.Run.WalkComplete = true
		out.Counters.Add(mergerepair.VerdictRepaired)
		out.Counters.Add(mergerepair.VerdictUnchangedAgrees)
		assert.Equal(t, 0, exitCode(out))
	})

	t.Run("errors exit 1", func(t *testing.T) {
		out := tallyReport{}
		out.Run.WalkComplete = true
		out.Counters.Add(mergerepair.VerdictError)
		assert.Equal(t, 1, exitCode(out))
	})

	t.Run("enumeration warnings exit 1", func(t *testing.T) {
		out := tallyReport{EnumerationWarnings: []checkError{{UserID: "auth0|x"}}}
		out.Run.WalkComplete = true
		assert.Equal(t, 1, exitCode(out))
	})

	t.Run("interrupted runs exit 1", func(t *testing.T) {
		out := tallyReport{Unchecked: 3}
		assert.Equal(t, 1, exitCode(out))
	})

	t.Run("empty runs exit 1", func(t *testing.T) {
		out := tallyReport{}
		out.Run.WalkComplete = true
		assert.Equal(t, 1, exitCode(out))
	})

	t.Run("a population with nobody selected exits 0", func(t *testing.T) {
		out := tallyReport{}
		out.Run.WalkComplete = true
		out.Run.Population = 5
		assert.Equal(t, 0, exitCode(out))
	})

	t.Run("a run where every examined holder was skipped exits 1", func(t *testing.T) {
		out := tallyReport{}
		out.Run.WalkComplete = true
		out.Run.Population = 5
		out.Counters.Add(mergerepair.VerdictSkippedNoLFID)
		assert.Equal(t, 1, exitCode(out))
	})

	t.Run("a truncated walk exits 1 even when every examined holder was clean", func(t *testing.T) {
		out := tallyReport{}
		out.Counters.Add(mergerepair.VerdictUnchangedAgrees)
		out.Run.WalkComplete = false
		assert.Equal(t, 1, exitCode(out), "a deterministic walk cut short blinds the same tail every run; it must be loud")
	})

	t.Run("a --limit canary is operator intent, not truncation: walk_complete stays true and exit follows the verdicts", func(t *testing.T) {
		out := tallyReport{}
		out.Run.Limit = 25
		out.Run.WalkComplete = true
		out.Counters.Add(mergerepair.VerdictUnchangedAgrees)
		assert.Equal(t, 0, exitCode(out))
	})
}

func TestProcessUserClassificationError(t *testing.T) {
	ctx := context.Background()
	pace := holderwalk.NewLimiter(6000)

	t.Run("an unrecognised resolve outcome is an error row with a message, not a nil dereference", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
				return nil, cdp.ErrMemberNotFound
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.Outcome("something-cdp-added-later"), MemberID: "leaked-member-id"}, nil
			},
		}
		verdict, _, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true}, repairUser())
		assert.Equal(t, mergerepair.VerdictError, verdict)
		require.Error(t, err, "run records checkErr.Error(); a nil here would panic and lose the whole tally")
		assert.Contains(t, err.Error(), "something-cdp-added-later")
		assert.NotContains(t, err.Error(), "leaked-member-id", "the message reaches stdout unredacted; it must carry no CDP identifier")
		assert.NotContains(t, err.Error(), "uuid-stale")
	})
}

func TestRunWritesNothingWhenNothingQualifies(t *testing.T) {
	ctx := context.Background()
	population := []holderUser{
		{UserID: "auth0|agree", Username: "alice", EmailVerified: true, StoredUUID: "uuid-a"},
		{UserID: "auth0|same", Username: "bob", EmailVerified: true, StoredUUID: "uuid-b"},
		{UserID: "auth0|gone", Username: "carol", EmailVerified: true, StoredUUID: "uuid-c"},
	}
	client := &stubCDPClient{
		listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
			if memberID == "uuid-a" {
				return []cdp.MemberIdentity{lfid("alice")}, nil
			}
			return nil, cdp.ErrMemberNotFound
		},
		resolveFn: func(_ context.Context, lfid, _ string) (cdp.ResolveResult, error) {
			if lfid == "bob" {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-b"}, nil
			}
			return cdp.ResolveResult{Outcome: cdp.OutcomeNoMatch}, nil
		},
	}
	writer := &stubWriter{}
	deps := repairDeps{
		client: client,
		writer: writer,
		list: func(context.Context) ([]holderUser, []string, error) {
			return population, nil, nil
		},
	}
	code, err := run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: false, live: true, direction: directionAsc})
	require.NoError(t, err)
	assert.Equal(t, 0, code)
	assert.Zero(t, writer.calls, "no qualifying repair means zero PATCH calls")
	assert.Equal(t, 2, client.resolveCalls, "agree short-circuits; same-member and no-match resolve once each")
}

func TestRunLimitIsIntentNotTruncation(t *testing.T) {
	// Guards the coupling a unit test on exitCode cannot: run itself must
	// leave walk_complete true under --limit, or every canary would exit 1.
	ctx := context.Background()
	population := []holderUser{
		{UserID: "auth0|1", Username: "alice", EmailVerified: true, StoredUUID: "uuid-a"},
		{UserID: "auth0|2", Username: "bob", EmailVerified: true, StoredUUID: "uuid-b"},
	}
	client := &stubCDPClient{
		listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
			return []cdp.MemberIdentity{lfid(map[string]string{"uuid-a": "alice", "uuid-b": "bob"}[memberID])}, nil
		},
	}
	deps := repairDeps{
		client: client,
		writer: &stubWriter{},
		list: func(context.Context) ([]holderUser, []string, error) {
			return population, nil, nil
		},
	}
	outPath := filepath.Join(t.TempDir(), "tally.json")
	code, err := run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: true, limit: 1, outPath: outPath, direction: directionAsc})
	require.NoError(t, err)
	assert.Equal(t, 0, code)

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var out tallyReport
	require.NoError(t, json.Unmarshal(raw, &out))
	assert.True(t, out.Run.WalkComplete, "--limit is operator intent; only deadline/interrupt truncation flips this")
	assert.Equal(t, 1, out.Run.Limit)
	assert.Equal(t, 1, out.Counters.Examined)
}

func TestResolveDirection(t *testing.T) {
	// Epoch-day parity, not year-day: Dec 31 -> Jan 1 must still alternate.
	even := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC) // day 20818 (even)
	odd := even.Add(24 * time.Hour)                       // Jan 1, day 20819
	require.Equal(t, int64(0), (even.Unix()/86400)%2, "fixture must land on an even epoch day")

	got, err := resolveDirection(directionAuto, even, 1)
	require.NoError(t, err)
	assert.Equal(t, directionAsc, got)
	got, err = resolveDirection(directionAuto, odd, 1)
	require.NoError(t, err)
	assert.Equal(t, directionDesc, got)

	for _, explicit := range []string{directionAsc, directionDesc} {
		got, err = resolveDirection(explicit, odd, 8)
		require.NoError(t, err)
		assert.Equal(t, explicit, got, "explicit direction ignores the clock")
	}

	_, err = resolveDirection("sideways", odd, 1)
	assert.Error(t, err)
	_, err = resolveDirection("", odd, 1)
	assert.Error(t, err, "empty is a usage error, never a silent default")
}

func TestRunDirectionDescSelectsNewestUnderLimit(t *testing.T) {
	// The walker enumerates ascending by updated_at; desc must reverse before
	// the --limit cut so a canary examines the newest N, and the tally must
	// say which way the walk ran.
	ctx := context.Background()
	population := []holderUser{
		{UserID: "auth0|old", Username: "old", EmailVerified: true, StoredUUID: "uuid-old"},
		{UserID: "auth0|mid", Username: "mid", EmailVerified: true, StoredUUID: "uuid-mid"},
		{UserID: "auth0|new", Username: "new", EmailVerified: true, StoredUUID: "uuid-new"},
	}
	var seen []string
	client := &stubCDPClient{
		listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
			seen = append(seen, memberID)
			return []cdp.MemberIdentity{lfid(strings.TrimPrefix(memberID, "uuid-"))}, nil
		},
	}
	newDeps := func() repairDeps {
		return repairDeps{
			client: client,
			writer: &stubWriter{},
			list: func(context.Context) ([]holderUser, []string, error) {
				return slices.Clone(population), nil, nil
			},
		}
	}
	runWith := func(direction string, limit int) tallyReport {
		seen = nil
		outPath := filepath.Join(t.TempDir(), "tally.json")
		code, err := run(ctx, newDeps(), repairOptions{ratePerMinute: 6000, dryRun: true, limit: limit, outPath: outPath, direction: direction})
		require.NoError(t, err)
		require.Equal(t, 0, code)
		raw, err := os.ReadFile(outPath)
		require.NoError(t, err)
		var out tallyReport
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}

	out := runWith(directionDesc, 2)
	assert.Equal(t, []string{"uuid-new", "uuid-mid"}, seen, "desc --limit 2 examines the newest two, newest first")
	assert.Equal(t, directionDesc, out.Run.Direction)
	assert.Equal(t, 2, out.Counters.Examined)

	out = runWith(directionAsc, 2)
	assert.Equal(t, []string{"uuid-old", "uuid-mid"}, seen, "asc --limit 2 examines the oldest two")
	assert.Equal(t, directionAsc, out.Run.Direction)

	// auto records the resolved direction, not the word "auto".
	fixed := time.Date(2026, 9, 11, 2, 30, 0, 0, time.UTC)
	outPath := filepath.Join(t.TempDir(), "tally.json")
	code, err := run(ctx, newDeps(), repairOptions{ratePerMinute: 6000, dryRun: true, outPath: outPath, direction: directionAuto, now: func() time.Time { return fixed }})
	require.NoError(t, err)
	require.Equal(t, 0, code)
	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var autoOut tallyReport
	require.NoError(t, json.Unmarshal(raw, &autoOut))
	want, err := resolveDirection(directionAuto, fixed, 1)
	require.NoError(t, err)
	assert.Equal(t, want, autoOut.Run.Direction)
	assert.NotEqual(t, directionAuto, autoOut.Run.Direction)
	// The fixed clock steers direction only; run timing stays on the real clock.
	assert.GreaterOrEqual(t, autoOut.DurationSeconds, 0.0)
	assert.False(t, autoOut.Run.FinishedAt.Before(autoOut.Run.StartedAt))
}

func TestResolveDirectionFlipsPerShardCycle(t *testing.T) {
	// With eight shards each slice comes round every eighth day; the direction
	// it meets must differ from last time, or its tail is never walked.
	const shards = 8
	start := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)
	for offset := range shards {
		day := start.AddDate(0, 0, offset)
		next := day.AddDate(0, 0, shards)
		require.Equal(t, shardForDay(day, shards), shardForDay(next, shards))

		first, err := resolveDirection(directionAuto, day, shards)
		require.NoError(t, err)
		second, err := resolveDirection(directionAuto, next, shards)
		require.NoError(t, err)
		assert.NotEqual(t, first, second, "day offset %d", offset)
	}
}

func holdersNamed(names ...string) []holderUser {
	out := make([]holderUser, len(names))
	for i, n := range names {
		out[i] = holderUser{UserID: "auth0|" + n, Username: n, StoredUUID: "uuid-" + n}
	}
	return out
}

func holderNames(holders []holderUser) []string {
	out := make([]string, len(holders))
	for i, h := range holders {
		out[i] = h.Username
	}
	return out
}

func TestSelectHolders(t *testing.T) {
	// Ascending by updated_at, as the walker returns them.
	population := holdersNamed("a", "b", "c", "d", "e")

	assert.Equal(t, []string{"a", "b", "c", "d", "e"},
		holderNames(selectHolders(population, 0, 1, 0, directionAsc)))
	assert.Equal(t, []string{"e", "d", "c", "b", "a"},
		holderNames(selectHolders(population, 0, 1, 0, directionDesc)))
	assert.Equal(t, []string{"e", "d", "a", "b", "c"},
		holderNames(selectHolders(population, 2, 1, 0, directionAsc)),
		"recent holders lead, newest first, and are not repeated")
	assert.Equal(t, []string{"e", "d", "c", "b", "a"},
		holderNames(selectHolders(population, 2, 1, 0, directionDesc)))
	assert.Equal(t, []string{"e", "d", "c", "b", "a"},
		holderNames(selectHolders(population, 50, 4, 1, directionAsc)),
		"a recent count past the population takes everyone")
	assert.Equal(t, []string{"a", "b", "c", "d", "e"}, holderNames(population),
		"the input keeps its order")
}

func TestSelectHoldersShardsPartitionTheOlderHolders(t *testing.T) {
	const shards, recent = 8, 10
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("user%04d", i)
	}
	population := holdersNamed(names...)
	newest := names[len(names)-recent:]

	seen := make(map[string]int)
	for shard := range shards {
		selected := holderNames(selectHolders(population, recent, shards, shard, directionAsc))
		require.ElementsMatch(t, newest, selected[:recent], "every shard walks the recent holders")
		for _, name := range selected[recent:] {
			seen[name]++
		}
		assert.InDelta(t, (len(names)-recent)/shards, len(selected)-recent, 40, "shard %d is balanced", shard)
	}
	require.Len(t, seen, len(names)-recent, "the shards cover every older holder")
	for name, count := range seen {
		assert.Equal(t, 1, count, "%s belongs to one shard", name)
	}
}

func TestRunWalksTodaysSelection(t *testing.T) {
	population := holdersNamed("a", "b", "c", "d", "e", "f", "g", "h", "i", "j")
	day := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)
	const shards, recent = 2, 3

	var walked []string
	deps := repairDeps{
		client: &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				name := strings.TrimPrefix(memberID, "uuid-")
				walked = append(walked, name)
				return []cdp.MemberIdentity{lfid(name)}, nil
			},
		},
		writer: &stubWriter{},
		list: func(context.Context) ([]holderUser, []string, error) {
			return slices.Clone(population), nil, nil
		},
	}

	outPath := filepath.Join(t.TempDir(), "tally.json")
	code, err := run(context.Background(), deps, repairOptions{
		ratePerMinute: 60000, dryRun: true, outPath: outPath, direction: directionAuto,
		recent: recent, shards: shards, now: func() time.Time { return day },
	})
	require.NoError(t, err)
	require.Equal(t, 0, code, "walking the whole selection is a conclusive run")

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var out tallyReport
	require.NoError(t, json.Unmarshal(raw, &out))

	want := selectHolders(population, recent, shards, shardForDay(day, shards), out.Run.Direction)
	assert.Equal(t, holderNames(want), walked)
	assert.Equal(t, len(want), out.Counters.Examined)
	assert.Equal(t, len(population), out.Run.Population)
	assert.Equal(t, recent, out.Run.Recent)
	assert.Equal(t, shards, out.Run.Shards)
	assert.Equal(t, shardForDay(day, shards), out.Run.Shard)
	assert.True(t, out.Run.WalkComplete)
	assert.Zero(t, out.Unchecked)
}

func TestRunSucceedsWhenTodaysShardIsEmpty(t *testing.T) {
	const shards = 8
	population := holdersNamed("a")
	day := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)
	for shardForDay(day, shards) == shardOf(population[0].UserID, shards) {
		day = day.AddDate(0, 0, 1)
	}

	deps := repairDeps{
		client: &stubCDPClient{},
		writer: &stubWriter{},
		list: func(context.Context) ([]holderUser, []string, error) {
			return population, nil, nil
		},
	}

	code, err := run(context.Background(), deps, repairOptions{
		ratePerMinute: 50, dryRun: true, direction: directionAsc, shards: shards,
		outPath: filepath.Join(t.TempDir(), "tally.json"),
		now:     func() time.Time { return day },
	})
	require.NoError(t, err)
	assert.Equal(t, 0, code)
}

func TestRunRejectsNegativeSelectionFlags(t *testing.T) {
	for name, opts := range map[string]repairOptions{
		"recent": {ratePerMinute: 50, direction: directionAsc, recent: -1},
		"shards": {ratePerMinute: 50, direction: directionAsc, shards: -1},
	} {
		t.Run(name, func(t *testing.T) {
			code, err := run(context.Background(), repairDeps{}, opts)
			assert.Equal(t, 2, code)
			assert.ErrorContains(t, err, "-"+name)
		})
	}
}

func TestRunRejectsUnknownDirection(t *testing.T) {
	code, err := run(context.Background(), repairDeps{}, repairOptions{ratePerMinute: 6000, dryRun: true, direction: "sideways"})
	assert.Error(t, err)
	assert.Equal(t, 2, code, "unknown -direction is a usage error like a bad -rate")
}

func TestRunWritesCountersOnlyTerminationSummary(t *testing.T) {
	// The kubelet caps the termination message at 4096 bytes and it is the
	// copy that outlives the log pipeline, so it must carry every counter and
	// no per-row lists — even when the repairs array would be large.
	ctx := context.Background()
	population := make([]holderUser, 0, 40)
	targets := map[string]string{}
	for i := range 40 {
		id := fmt.Sprintf("u%03d", i)
		population = append(population, holderUser{UserID: "auth0|" + id, Username: id, EmailVerified: true, StoredUUID: "stale-" + id})
		targets["fresh-"+id] = id
	}
	client := &stubCDPClient{
		listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
			if strings.HasPrefix(memberID, "stale-") {
				return nil, cdp.ErrMemberNotFound
			}
			return []cdp.MemberIdentity{lfid(targets[memberID])}, nil
		},
		resolveFn: func(_ context.Context, username, _ string) (cdp.ResolveResult, error) {
			return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "fresh-" + username}, nil
		},
	}
	termPath := filepath.Join(t.TempDir(), "termination-log")
	require.NoError(t, os.WriteFile(termPath, nil, 0o644), "the kubelet pre-creates the file; its presence is the in-pod signal")
	deps := repairDeps{client: client, writer: &stubWriter{}, stdout: io.Discard,
		list: func(context.Context) ([]holderUser, []string, error) { return population, nil, nil }}
	code, err := run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc, terminationPath: termPath})
	require.NoError(t, err)
	require.Equal(t, 0, code)

	raw, err := os.ReadFile(termPath)
	require.NoError(t, err)
	assert.Less(t, len(raw), 4096, "must fit the kubelet termination-message cap regardless of repair volume")
	assert.Equal(t, 1, strings.Count(string(raw), "\n"), "one JSON line")
	var summary map[string]any
	require.NoError(t, json.Unmarshal(raw, &summary))
	assert.NotContains(t, summary, "repairs", "per-row lists stay out of the summary")
	assert.NotContains(t, string(raw), "auth0|", "no identifiers, so nothing to redact")
	counters := summary["counters"].(map[string]any)
	assert.EqualValues(t, 40, counters["examined"])
	assert.EqualValues(t, 40, counters["repaired"])
	assert.EqualValues(t, true, summary["run"].(map[string]any)["walk_complete"])
	assert.EqualValues(t, 0, summary["unchecked"])
	// Both cap flags travel with the summary: it is the recovery artifact, so
	// a capped list must be distinguishable from an exact count for repairs
	// and error samples alike.
	assert.Contains(t, summary, "repairs_truncated")
	assert.Contains(t, summary, "error_samples_truncated")
}

func TestRunTerminationSummaryIsBestEffort(t *testing.T) {
	// A missing path (local run without the kubelet mount) must be silent and
	// must not turn a clean run into a failure; the stdout tally is the
	// contract artifact.
	client := &stubCDPClient{listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
		return []cdp.MemberIdentity{lfid("alice")}, nil // stored member alive and agrees
	}}
	code, err := run(context.Background(), repairDeps{client: client, writer: &stubWriter{}, stdout: io.Discard,
		list: func(context.Context) ([]holderUser, []string, error) {
			return []holderUser{{UserID: "auth0|1", Username: "alice", EmailVerified: true, StoredUUID: "uuid-a"}}, nil, nil
		}}, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc, terminationPath: filepath.Join(t.TempDir(), "missing-dir", "termination-log")})
	require.NoError(t, err)
	assert.Equal(t, 0, code)
}

func TestHoldBeforeExitBasics(t *testing.T) {
	started := time.Now()
	holdBeforeExit(nil, 0)
	assert.Less(t, time.Since(started), 50*time.Millisecond, "zero hold returns immediately")

	started = time.Now()
	holdBeforeExit(nil, 80*time.Millisecond)
	assert.GreaterOrEqual(t, time.Since(started), 80*time.Millisecond, "positive hold waits; nil registration only ever times out")
}

func TestTermSignalsCountsFromOneRegistration(t *testing.T) {
	// Kubernetes sends exactly one SIGTERM per pod. The hold survives the first
	// signal the process ever receives and ends on the second, and the count
	// comes from the single process-wide registration — the same number
	// whether the first signal truncated the walk or landed during the hold.
	sendSIGINT := func(after time.Duration) {
		go func() { time.Sleep(after); _ = syscall.Kill(syscall.Getpid(), syscall.SIGINT) }()
	}
	waitCount := func(ts *termSignals, want int32) {
		deadline := time.Now().Add(2 * time.Second)
		for ts.count.Load() < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		require.GreaterOrEqual(t, ts.count.Load(), want, "signal delivery")
	}

	t.Run("first signal cancels the run and is absorbed by the hold", func(t *testing.T) {
		ctx, ts := newTermSignals(context.Background())
		defer ts.stop()
		sendSIGINT(10 * time.Millisecond)
		waitCount(ts, 1)
		assert.Error(t, ctx.Err(), "the first signal cancels the run context")
		started := time.Now()
		holdBeforeExit(ts, 200*time.Millisecond)
		assert.GreaterOrEqual(t, time.Since(started), 200*time.Millisecond, "one signal so far: the hold runs to its end (truncated-walk path)")
	})

	t.Run("clean run: a signal during the hold is the first and is absorbed", func(t *testing.T) {
		_, ts := newTermSignals(context.Background())
		defer ts.stop()
		started := time.Now()
		sendSIGINT(20 * time.Millisecond)
		holdBeforeExit(ts, 250*time.Millisecond)
		assert.GreaterOrEqual(t, time.Since(started), 250*time.Millisecond, "an eviction during a clean run's hold must not end it")
		assert.EqualValues(t, 1, ts.count.Load())
	})

	t.Run("second signal ends the hold on either path", func(t *testing.T) {
		_, ts := newTermSignals(context.Background())
		defer ts.stop()
		sendSIGINT(10 * time.Millisecond)
		waitCount(ts, 1)
		started := time.Now()
		sendSIGINT(30 * time.Millisecond)
		holdBeforeExit(ts, time.Hour)
		assert.Less(t, time.Since(started), 2*time.Second, "second signal (local Ctrl-C twice) must end the hold")
	})

	t.Run("run integration: cancelled ctx does not shorten the hold", func(t *testing.T) {
		ctx, ts := newTermSignals(context.Background())
		defer ts.stop()
		sendSIGINT(10 * time.Millisecond)
		waitCount(ts, 1)
		require.Error(t, ctx.Err())
		client := &stubCDPClient{listFn: func(_ context.Context, _ string) ([]cdp.MemberIdentity, error) {
			return []cdp.MemberIdentity{lfid("alice")}, nil
		}}
		deps := repairDeps{client: client, writer: &stubWriter{}, stdout: io.Discard,
			list: func(context.Context) ([]holderUser, []string, error) {
				return []holderUser{{UserID: "auth0|1", Username: "alice", EmailVerified: true, StoredUUID: "uuid-a"}}, nil, nil
			}}
		started := time.Now()
		_, _ = run(ctx, deps, repairOptions{ratePerMinute: 6000, dryRun: true, direction: directionAsc, exitHold: 150 * time.Millisecond, signals: ts})
		assert.GreaterOrEqual(t, time.Since(started), 150*time.Millisecond, "truncated run still gets its full drain window")
	})
}

func TestTallyJSONKeys(t *testing.T) {
	var tally mergerepair.Tally
	tally.Add(mergerepair.VerdictUnchangedAgrees)
	tally.Add(mergerepair.VerdictTargetHoldsAlias)
	encoded, err := json.Marshal(tally)
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"unchanged_agrees":1`)
	assert.Contains(t, string(encoded), `"target_holds_alias":1`)
	assert.NotContains(t, string(encoded), "blob")
}

func TestProcessUserMixedCaseStoredUUID(t *testing.T) {
	ctx := context.Background()
	pace := holderwalk.NewLimiter(6000)

	t.Run("legacy uppercase stored value still repairs", func(t *testing.T) {
		user := repairUser()
		user.StoredUUID = "UUID-STALE"
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "UUID-STALE" {
					return nil, cdp.ErrMemberNotFound
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		verdict, to, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true}, user)
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict)
		assert.Equal(t, "uuid-fresh", to)
	})
}

func TestProcessUserForeignHolder(t *testing.T) {
	ctx := context.Background()
	pace := holderwalk.NewLimiter(6000)

	t.Run("alive stored member holding someone else's LFID still resolves; a 404 parks it as the foreign-holder class", func(t *testing.T) {
		// Wrong-person holder with no verified email: resolve is LFID-only
		// and returns a plain 404, so only the stored evidence can name the
		// row. Nothing is written in live mode while the clear-vs-leave
		// policy is pending.
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				assert.Equal(t, "uuid-stale", memberID)
				return []cdp.MemberIdentity{lfid("someone-else")}, nil
			},
			resolveFn: func(_ context.Context, _, email string) (cdp.ResolveResult, error) {
				assert.Empty(t, email)
				return cdp.ResolveResult{Outcome: cdp.OutcomeNoMatch}, nil
			},
		}
		writer := &stubWriter{}
		unverified := repairUser()
		unverified.EmailVerified = false
		verdict, to, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: false, live: true}, unverified)
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictStoredForeignHolder, verdict)
		assert.Empty(t, to)
		assert.Equal(t, 1, client.resolveCalls, "the stored evidence never skips resolve: the own member may live elsewhere")
		assert.Zero(t, writer.calls)
	})

	t.Run("alive stored member holding someone else's LFID is repaired when resolve finds the own member elsewhere", func(t *testing.T) {
		client := &stubCDPClient{
			listFn: func(_ context.Context, memberID string) ([]cdp.MemberIdentity, error) {
				if memberID == "uuid-stale" {
					return []cdp.MemberIdentity{lfid("someone-else")}, nil
				}
				return []cdp.MemberIdentity{lfid("psmith")}, nil
			},
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeFound, MemberID: "uuid-fresh"}, nil
			},
		}
		writer := &stubWriter{}
		verdict, to, err := processUser(ctx, client, writer, pace, repairFlags{dryRun: false, live: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictRepaired, verdict, "replacing a wrong-person UUID beats parking it")
		assert.Equal(t, "uuid-fresh", to)
		require.Len(t, writer.froms, 1)
		assert.Equal(t, "uuid-stale", writer.froms[0])
	})

	t.Run("without the pre-filter the 409 foreign reason still lands in the same bucket", func(t *testing.T) {
		client := &stubCDPClient{
			resolveFn: func(_ context.Context, _, _ string) (cdp.ResolveResult, error) {
				return cdp.ResolveResult{Outcome: cdp.OutcomeConflict, ConflictReason: cdp.ConflictReasonForeignLFID}, nil
			},
		}
		verdict, _, err := processUser(ctx, client, &stubWriter{}, pace, repairFlags{dryRun: true, noPrefilter: true}, repairUser())
		require.NoError(t, err)
		assert.Equal(t, mergerepair.VerdictStoredForeignHolder, verdict)
		assert.Zero(t, client.listCalls, "audit mode skips the stored read by design")
	})
}
