// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

// Command cdp-merge-repair is the scheduled counterpart to the Release Gate's
// live-sample tool (cmd/cdp-reconcile-sample): instead of sampling, it walks
// the Auth0 users carrying a stored `cdp_uuid`, re-derives each against live
// CDP, and repairs the superseded ones whose resolve target provably belongs
// to the same person (linuxfoundation/segment-web-scripts#43).
//
// By default one run walks every holder. A population too large for one run
// is covered over several: --shards splits it into fixed slices walked one per
// UTC day, and --recent walks the most recently updated holders every run.
//
// Only a resolve to a different member whose identities hold exactly the
// holder's own LFID is a repair, written with `cdp_uuid_source =
// "merge-repair"` through the writer's compare-and-swap. Every other outcome
// is a reasoned no-write — including a multi-LFID blob member (tallied as
// foreign) and holders whose identifiers no longer resolve.
//
// Dry-run by default: live writes require --dry-run=false together with
// --live. Every CDP call takes one limiter slot (default 50/min); the JSON
// tally goes to stdout or --out, and JSON logs go to stderr.
//
// Environment — the same keys the service uses: AUTH0_DOMAIN (or AUTH0_TENANT),
// AUTH0_AUDIENCE, the Auth0 M2M client credentials (AUTH0_M2M_CLIENT_ID,
// AUTH0_M2M_PRIVATE_BASE64_KEY), CDP_BASE_URL, and CDP_AUDIENCE. The CDP token
// comes from the service M2M app audience-switched; there is no dedicated
// merge-repair client.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0/holderwalk"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/cdp"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/cdpidentity"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/mergerepair"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	lferrors "github.com/linuxfoundation/lfx-v2-auth-service/pkg/errors"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
	logging "github.com/linuxfoundation/lfx-v2-auth-service/pkg/log"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/redaction"
)

// holderUser is one enumerated user: the shared holder shape, aliased so the
// repair verdicts keep their names.
type holderUser = holderwalk.Holder

// repairRecord is one applied (live) or would-apply (dry-run) repair. The
// follow-up needs actionable identifiers, so they are carried verbatim into
// the --out file (0600) and redacted only on the stdout sink, which lands in
// pod logs.
type repairRecord struct {
	UserID string `json:"user_id"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// checkError is one inconclusive user or enumeration warning.
type checkError struct {
	UserID  string `json:"user_id"`
	Message string `json:"message"`
}

// repairFlags carries the effective run mode. Live is already resolved:
// --live counts only together with --dry-run=false, anything else stays a
// dry run.
type repairFlags struct {
	dryRun      bool
	live        bool
	noPrefilter bool
}

// prefilter reports whether the stored-member read gates the resolve.
func (f repairFlags) prefilter() bool {
	return !f.noPrefilter
}

// tallyReport is the JSON artifact of one run. Unknown fields MUST be ignored
// by readers.
type tallyReport struct {
	Run struct {
		Mode          string `json:"mode"`
		RatePerMinute int    `json:"rate_per_min"`
		Limit         int    `json:"limit"`
		Prefilter     bool   `json:"prefilter"`
		Direction     string `json:"direction"`
		// Recent, Shards and Shard describe which holders this run selected
		// out of Population. Shard is 0 when Shards is 1.
		Recent     int       `json:"recent"`
		Shards     int       `json:"shards"`
		Shard      int       `json:"shard"`
		Population int       `json:"population"`
		StartedAt  time.Time `json:"started_at"`
		FinishedAt time.Time `json:"finished_at"`
		// WalkComplete reports that every selected holder was walked.
		WalkComplete bool `json:"walk_complete"`
	} `json:"run"`
	Counters mergerepair.Tally `json:"counters"`
	Totals   struct {
		Touched int `json:"touched"`
		NoWrite int `json:"no_write"`
	} `json:"totals"`
	Repairs               []repairRecord `json:"repairs"`
	RepairsTruncated      bool           `json:"repairs_truncated"`
	ErrorSamples          []checkError   `json:"error_samples"`
	ErrorSamplesTruncated bool           `json:"error_samples_truncated"`
	EnumerationWarnings   []checkError   `json:"enumeration_warnings"`
	Unchecked             int            `json:"unchecked"`
	DurationSeconds       float64        `json:"duration_seconds"`
	// IdentifiersRedacted marks the stdout copy, whose user ids and UUIDs
	// (including any echoed in error messages) are redacted because
	// container logs have no per-record deletion.
	IdentifiersRedacted bool `json:"identifiers_redacted"`
}

// redacted returns the copy safe for a log sink: counters intact, every
// user id and UUID passed through redaction.Redact, and every error message
// stripped of the identifiers an upstream error can echo.
func (t tallyReport) redacted() tallyReport {
	out := t
	out.IdentifiersRedacted = true
	out.Repairs = make([]repairRecord, len(t.Repairs))
	for i, r := range t.Repairs {
		out.Repairs[i] = repairRecord{
			UserID: redaction.Redact(r.UserID),
			Before: redaction.Redact(r.Before),
			After:  redaction.Redact(r.After),
		}
	}
	out.ErrorSamples = redactedErrors(t.ErrorSamples)
	out.EnumerationWarnings = redactedErrors(t.EnumerationWarnings)
	return out
}

func redactedErrors(in []checkError) []checkError {
	out := make([]checkError, len(in))
	for i, e := range in {
		out[i] = checkError{UserID: redaction.Redact(e.UserID), Message: redactMessage(e.Message)}
	}
	return out
}

// redactMessage strips identifiers an upstream error may echo: URLs (request
// paths carry member and user ids), emails, JWTs, and bare UUIDs.
func redactMessage(msg string) string {
	return redaction.RedactUUIDs(httpclient.SanitizeError(errors.New(msg)))
}

// processUser classifies one holder and, in live mode only, CAS-writes a
// repair. The returned member id is set only for a repair. A writer error —
// including a CAS mismatch, which means the stored value moved mid-run — is
// an error verdict, never a skip.
func processUser(ctx context.Context, client cdp.Client, writer port.CDPMetadataRepairer, pace *holderwalk.Limiter, flags repairFlags, u holderUser) (mergerepair.Verdict, string, error) {
	if strings.TrimSpace(u.Username) == "" {
		return mergerepair.VerdictSkippedNoLFID, "", nil
	}

	stored := mergerepair.StoredCheck{}
	if flags.prefilter() {
		held, err := holderwalk.CallWithRateLimitRetry(ctx, pace, func(callCtx context.Context) ([]cdp.MemberIdentity, error) {
			return client.ListIdentities(callCtx, u.StoredUUID)
		})
		if err != nil {
			if errors.Is(err, cdp.ErrMemberNotFound) {
				stored = mergerepair.StoredCheck{Found: false}
			} else {
				return mergerepair.VerdictError, "", err
			}
		} else {
			_, foreign := cdpidentity.ForeignLFID(held, u.Username)
			stored = mergerepair.StoredCheck{
				Found: true,
				// Own agreement needs a verified carry: resolve ignores
				// unverified identities, so an unverified own LFID must
				// not short-circuit before resolve. The foreign arm
				// keeps the full set, mirroring the target guard.
				HoldsOwnLFID:     cdpidentity.HoldsLFID(mergerepair.VerifiedOnly(held), u.Username),
				HoldsForeignLFID: foreign,
			}
			if stored.HoldsOwnLFID {
				return mergerepair.VerdictUnchangedAgrees, "", nil
			}
			// A stored member holding somebody else's LFID still goes to
			// resolve: the user's own member may live elsewhere, and
			// replacing the wrong-person UUID beats any clear policy.
		}
	}

	email := ""
	if u.EmailVerified {
		email = u.Email
	}
	resolved, err := holderwalk.CallWithRateLimitRetry(ctx, pace, func(callCtx context.Context) (cdp.ResolveResult, error) {
		return client.Resolve(callCtx, u.Username, email)
	})
	if err != nil {
		return mergerepair.VerdictError, "", err
	}

	var target []cdp.MemberIdentity
	if resolved.Outcome == cdp.OutcomeFound && !strings.EqualFold(strings.TrimSpace(resolved.MemberID), strings.TrimSpace(u.StoredUUID)) {
		held, err := holderwalk.CallWithRateLimitRetry(ctx, pace, func(callCtx context.Context) ([]cdp.MemberIdentity, error) {
			return client.ListIdentities(callCtx, resolved.MemberID)
		})
		if err != nil {
			// The target vanished between resolve and read, or the read
			// failed: either way nothing may be stored off this answer.
			return mergerepair.VerdictError, "", err
		}
		target = held
	}

	verdict, to := mergerepair.Classify(
		mergerepair.Holder{UserID: u.UserID, Username: u.Username, StoredUUID: u.StoredUUID},
		stored,
		mergerepair.ResolveCheck{Outcome: resolved.Outcome, MemberID: resolved.MemberID, ConflictReason: resolved.ConflictReason},
		target,
	)
	if verdict == mergerepair.VerdictError {
		// Classify's fail-loud row for inputs it does not recognise; carry a
		// message so the tally records it instead of run dereferencing nil.
		// Identifier-free: the message survives stdout redaction verbatim,
		// and the row's user_id already names it in the --out report.
		return verdict, "", fmt.Errorf("unclassifiable holder: resolve outcome %q, member id present: %t",
			resolved.Outcome, strings.TrimSpace(resolved.MemberID) != "")
	}
	if verdict != mergerepair.VerdictRepaired || !flags.live {
		return verdict, to, nil
	}
	if writer == nil {
		return mergerepair.VerdictError, "", errors.New("live repair needs a metadata writer")
	}
	if err := writeRepairWithRetry(ctx, writer, u.UserID, u.StoredUUID, to); err != nil {
		return mergerepair.VerdictError, "", err
	}
	return verdict, to, nil
}

// auth0WriteMaxAttempts bounds waits on a throttled Management write: the
// repair is one PATCH per qualifying holder, so a limit that outlasts five
// bounded waits is an outage the next day's run retries, not this row's.
const auth0WriteMaxAttempts = 5

// writeRepairWithRetry waits out a bare RateLimited from the repair writer
// instead of erroring the row on transient Auth0 throttling. Any other error
// — including a CAS Conflict, which means the stored value moved mid-run —
// returns immediately: refusing to clobber is the point, not a retry case.
func writeRepairWithRetry(ctx context.Context, writer port.CDPMetadataRepairer, userID, from, to string) error {
	for attempt := 1; ; attempt++ {
		err := writer.WriteCDPMetadataRepair(ctx, userID, from, port.CDPMetadata{
			UUID:   to,
			Source: constants.CDPUUIDSourceMergeRepair,
		})
		var limited lferrors.RateLimited
		if !errors.As(err, &limited) || attempt >= auth0WriteMaxAttempts {
			return err
		}
		waitFor := holderwalk.BoundedRetryAfter(limited.RetryAfter)
		slog.WarnContext(ctx, "Auth0 throttled the repair write, waiting",
			"retry_after", waitFor.String(), "attempt", attempt)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(waitFor):
		}
	}
}

// repairDeps carries the seams run needs; tests substitute stubs for all of
// them. stdout is the redacted tally sink when --out is unset; nil means
// os.Stdout.
type repairDeps struct {
	client cdp.Client
	writer port.CDPMetadataRepairer
	list   func(context.Context) ([]holderUser, []string, error)
	stdout io.Writer
}

// repairOptions mirrors the CLI flags.
type repairOptions struct {
	ratePerMinute int
	limit         int
	dryRun        bool
	live          bool
	noPrefilter   bool
	outPath       string
	direction     string
	// recent is how many of the newest-updated holders every run walks.
	recent int
	// shards splits the holders into that many slices, one walked per UTC
	// day; 0 or 1 walks them all.
	shards int
	// now supplies the clock for direction=auto and the day's shard; nil means time.Now.
	// Run timing (StartedAt/FinishedAt/DurationSeconds) always uses the real clock.
	now func() time.Time
	// terminationPath receives the counters-only summary; empty disables it.
	terminationPath string
	// exitHold is how long to linger after the tally is written; zero exits at once.
	exitHold time.Duration
	// signals is the process-wide termination-signal registration the hold
	// consults; nil (tests) means the hold only ever times out.
	signals *termSignals
}

// defaultTerminationPath is the kubelet's default terminationMessagePath: a
// bind mount, so it is writable under readOnlyRootFilesystem, and its
// contents surface in pod.status.containerStatuses[].state.terminated.message.
const defaultTerminationPath = "/dev/termination-log"

// defaultExitHold gives the node's log shipper time to drain the last stdout
// write before the container is finalized and its log file reaped. The chart
// passes --exit-hold explicitly from mergeRepair.exitHoldSeconds and derives
// terminationGracePeriodSeconds from the same value, so the two cannot drift.
const defaultExitHold = 60 * time.Second

// unsetExitHold is the --exit-hold flag's "not given" sentinel; the effective
// default then follows the tally sink (see realMain).
const unsetExitHold = -1

// terminationSummary is the tally minus its per-row lists: the kubelet caps
// the termination message at 4096 bytes, and the counters are what a
// truncated-night readout needs.
type terminationSummary struct {
	Run                   any               `json:"run"`
	Counters              mergerepair.Tally `json:"counters"`
	Totals                any               `json:"totals"`
	Unchecked             int               `json:"unchecked"`
	DurationSeconds       float64           `json:"duration_seconds"`
	RepairsTruncated      bool              `json:"repairs_truncated"`
	ErrorSamplesTruncated bool              `json:"error_samples_truncated"`
	EnumerationWarnings   int               `json:"enumeration_warnings"`
	ErrorSamples          int               `json:"error_samples"`
}

// writeTerminationSummary writes the counters-only summary as one JSON line.
// Best effort by design: the stdout tally is the contract artifact; this is
// the copy that outlives the log pipeline. No identifiers are included, so
// no redaction question arises. The kubelet pre-creates the termination file
// in every container, so "path exists" is the in-pod signal: a dev machine
// (no such file) stays silent instead of warning on every local run.
func writeTerminationSummary(out tallyReport, path string) {
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	summary := terminationSummary{
		Run:                   out.Run,
		Counters:              out.Counters,
		Totals:                out.Totals,
		Unchecked:             out.Unchecked,
		DurationSeconds:       out.DurationSeconds,
		RepairsTruncated:      out.RepairsTruncated,
		ErrorSamplesTruncated: out.ErrorSamplesTruncated,
		EnumerationWarnings:   len(out.EnumerationWarnings),
		ErrorSamples:          len(out.ErrorSamples),
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		slog.Warn("merge-repair termination summary not encoded", "error", err)
		return
	}
	if err := os.WriteFile(path, append(encoded, '\n'), 0o644); err != nil {
		slog.Warn("merge-repair termination summary not written", "path", path, "error", err)
	}
}

// Walk directions. The walker enumerates the whole population ascending by
// updated_at, so desc is a slice reversal before the --limit cut: a
// deadline-truncated walk always skips a tail, and alternating which tail
// keeps the blind spot from being the same holders every time.
const (
	directionAsc  = "asc"
	directionDesc = "desc"
	directionAuto = "auto"
)

const secondsPerDay = 86400

// resolveDirection maps the flag to asc or desc. auto flips once per shard
// cycle (every day when unsharded), so a slice faces the opposite way each time
// it comes round. It counts from the epoch day, not the year day, which repeats
// across Dec 31 -> Jan 1.
func resolveDirection(value string, now time.Time, shards int) (string, error) {
	switch value {
	case directionAsc, directionDesc:
		return value, nil
	case directionAuto:
		cycle := now.UTC().Unix() / secondsPerDay / int64(max(shards, 1))
		if cycle%2 == 0 {
			return directionAsc, nil
		}
		return directionDesc, nil
	default:
		return "", fmt.Errorf("-direction must be asc, desc or auto, got %q", value)
	}
}

// shardForDay is the slice walked on now's UTC day.
func shardForDay(now time.Time, shards int) int {
	return int(now.UTC().Unix() / secondsPerDay % int64(max(shards, 1)))
}

// shardOf assigns a user to a slice. It depends on the user id alone, so a
// holder stays in its slice however the population around it changes.
func shardOf(userID string, shards int) int {
	sum := sha256.Sum256([]byte(userID))
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(shards))
}

// selectHolders picks and orders one run's walk from the population, which is
// ascending by updated_at. The newest `recent` holders come first, newest
// first, so truncation never reaches them before the rest; then the holders of
// today's shard among the others, in the walk direction.
func selectHolders(population []holderUser, recent, shards, shard int, direction string) []holderUser {
	cut := len(population) - min(recent, len(population))
	selected := slices.Clone(population[cut:])
	slices.Reverse(selected)

	first := len(selected)
	for _, u := range population[:cut] {
		if shards <= 1 || shardOf(u.UserID, shards) == shard {
			selected = append(selected, u)
		}
	}
	if direction == directionDesc {
		slices.Reverse(selected[first:])
	}
	return selected
}

// maxRepairRecords caps the per-repair listing in the tally; the counters
// stay authoritative past it.
const maxRepairRecords = 1000

// maxErrorSamples caps the per-error listing the same way: an outage mid-walk
// must not turn every remaining holder into an identifier in the tally.
const maxErrorSamples = 1000

// defaultRatePerMinute is the agreed CDP ceiling for this job.
const defaultRatePerMinute = 50

// run executes the whole repair pass over the enumerated population.
func run(ctx context.Context, deps repairDeps, opts repairOptions) (int, error) {
	if opts.ratePerMinute <= 0 {
		return 2, fmt.Errorf("-rate must be positive, got %d", opts.ratePerMinute)
	}
	if opts.ratePerMinute > defaultRatePerMinute {
		slog.WarnContext(ctx, "CDP rate above the agreed ceiling; the budget is shared with login and provisioning",
			"rate", opts.ratePerMinute, "ceiling", defaultRatePerMinute)
	}
	if opts.limit < 0 {
		return 2, fmt.Errorf("-limit must be zero or positive, got %d", opts.limit)
	}
	if opts.recent < 0 {
		return 2, fmt.Errorf("-recent must be zero or positive, got %d", opts.recent)
	}
	if opts.shards < 0 {
		return 2, fmt.Errorf("-shards must be zero or positive, got %d", opts.shards)
	}
	now := opts.now
	if now == nil {
		now = time.Now
	}
	// One reading, so the direction and the shard agree on the day.
	day := now()
	shards := max(opts.shards, 1)
	shard := shardForDay(day, shards)
	direction, err := resolveDirection(opts.direction, day, shards)
	if err != nil {
		return 2, err
	}
	live := opts.live && !opts.dryRun
	if opts.live && opts.dryRun {
		slog.WarnContext(ctx, "--live without --dry-run=false stays a dry run")
	}
	mode := "dry-run"
	if live {
		mode = "live"
	}

	started := time.Now()
	out := tallyReport{
		Repairs:             []repairRecord{},
		ErrorSamples:        []checkError{},
		EnumerationWarnings: []checkError{},
	}
	out.Run.Mode = mode
	out.Run.RatePerMinute = opts.ratePerMinute
	out.Run.Limit = opts.limit
	out.Run.Prefilter = !opts.noPrefilter
	out.Run.Direction = direction
	out.Run.Recent = opts.recent
	out.Run.Shards = shards
	out.Run.Shard = shard
	out.Run.StartedAt = started.UTC()
	slog.InfoContext(ctx, "merge-repair walk direction", "direction", direction, "requested", opts.direction)

	population, malformed, err := deps.list(ctx)
	if err != nil {
		// No holders, no artifact: emit the failure tally anyway so the
		// scheduled run still reports walk_complete:false on the sink
		// instead of leaving only a log line. Counters stay zero — nobody
		// was examined — the warning names the cause, and the returned
		// error still drives exit 1. Walk errors are page-level status and
		// bounds, safe for the stdout sink verbatim.
		out.Run.FinishedAt = time.Now().UTC()
		out.Run.WalkComplete = false
		out.DurationSeconds = time.Since(started).Seconds()
		out.EnumerationWarnings = append(out.EnumerationWarnings, checkError{Message: errMessage(err)})
		// Both nets, unconditionally: the termination summary must not depend
		// on the stdout/--out sink succeeding, or a closed sink loses both.
		werr := writeTally(out, opts.outPath, deps.stdout)
		writeTerminationSummary(out, opts.terminationPath)
		if werr != nil {
			slog.WarnContext(ctx, "merge-repair failed to write the failure tally", "error", werr)
		}
		holdBeforeExit(opts.signals, opts.exitHold)
		if werr != nil {
			return 1, errors.Join(err, werr)
		}
		return 1, err
	}
	out.Run.Population = len(population)
	// Order before the cut so desc --limit N examines the newest-updated N,
	// not the oldest N in reverse.
	population = selectHolders(population, opts.recent, shards, shard, direction)
	slog.InfoContext(ctx, "merge-repair walk selection",
		"population", out.Run.Population, "selected", len(population),
		"recent", opts.recent, "shards", shards, "shard", shard)
	if opts.limit > 0 && len(population) > opts.limit {
		population = population[:opts.limit]
	}

	for _, userID := range malformed {
		// A user whose stored value cannot even be read is never assumed to
		// agree — malformed records force a nonzero exit.
		out.EnumerationWarnings = append(out.EnumerationWarnings, checkError{UserID: userID, Message: "matched _exists_:app_metadata.cdp_uuid but carries no usable string value"})
	}

	flags := repairFlags{dryRun: opts.dryRun, live: live, noPrefilter: opts.noPrefilter}
	pace := holderwalk.NewLimiter(opts.ratePerMinute)
	for i, user := range population {
		if ctx.Err() != nil {
			out.Unchecked = len(population) - i
			break
		}

		verdict, to, checkErr := processUser(ctx, deps.client, deps.writer, pace, flags, user)
		out.Counters.Add(verdict)
		switch verdict {
		case mergerepair.VerdictRepaired:
			if len(out.Repairs) < maxRepairRecords {
				out.Repairs = append(out.Repairs, repairRecord{UserID: user.UserID, Before: user.StoredUUID, After: to})
			} else {
				out.RepairsTruncated = true
			}
			slog.InfoContext(ctx, "merge-repair verdict",
				"verdict", string(verdict), "user_id", redaction.Redact(user.UserID), "live", live)
		case mergerepair.VerdictError:
			if len(out.ErrorSamples) < maxErrorSamples {
				out.ErrorSamples = append(out.ErrorSamples, checkError{UserID: user.UserID, Message: errMessage(checkErr)})
			} else {
				out.ErrorSamplesTruncated = true
			}
		}

		if (i+1)%100 == 0 {
			slog.InfoContext(ctx, "merge-repair progress", "checked", i+1, "of", len(population))
		}
	}
	out.Run.FinishedAt = time.Now().UTC()
	out.Run.WalkComplete = ctx.Err() == nil
	out.DurationSeconds = time.Since(started).Seconds()

	if live {
		out.Totals.Touched = out.Counters.Repaired
	}
	out.Totals.NoWrite = out.Counters.Examined - out.Totals.Touched

	// Both nets, unconditionally. The counters-only summary goes to the
	// kubelet termination message, which lands in the pod object (etcd) and
	// survives container-log GC and node teardown — three nightly stdout
	// tallies were lost at pod exit before this existed. It must not depend
	// on the stdout/--out write succeeding: a closed sink would otherwise
	// lose both artifacts. Best effort: a missing path or write error never
	// fails the run.
	werr := writeTally(out, opts.outPath, deps.stdout)
	writeTerminationSummary(out, opts.terminationPath)
	if werr != nil {
		slog.WarnContext(ctx, "merge-repair failed to write the tally", "error", werr)
	}

	slog.InfoContext(ctx, "merge-repair finished",
		"mode", mode,
		"examined", out.Counters.Examined,
		"repaired", out.Counters.Repaired,
		"touched", out.Totals.Touched,
		"unchecked", out.Unchecked,
	)

	holdBeforeExit(opts.signals, opts.exitHold)

	if werr != nil {
		return 1, werr
	}
	return exitCode(out), nil
}

// termSignals is the process's single registration for SIGINT/SIGTERM. One
// goroutine drains the channel, counts every signal, and cancels the run
// context on the first. Registering exactly once matters: signal.Notify
// fans a signal out to every registered channel, so a second registration
// (a fresh NotifyContext inside the hold) would count the same signal twice
// or miss one that landed between the two registrations.
type termSignals struct {
	count  atomic.Int32
	cancel context.CancelFunc
	stop   func()
}

// newTermSignals arms the registration and returns the run context, which is
// cancelled on the first termination signal.
func newTermSignals(parent context.Context) (context.Context, *termSignals) {
	ctx, cancel := context.WithCancel(parent)
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	ts := &termSignals{cancel: cancel}
	done := make(chan struct{})
	go func() {
		for range ch {
			if ts.count.Add(1) == 1 {
				cancel()
			}
		}
		close(done)
	}()
	ts.stop = func() {
		signal.Stop(ch)
		close(ch)
		<-done
		cancel()
	}
	return ctx, ts
}

// waitSecond blocks until a second termination signal has been counted or
// the duration elapses. Nil-safe so tests can call the hold without a
// registration.
func (ts *termSignals) waitSecond(d time.Duration) {
	deadline := time.After(d)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if ts != nil && ts.count.Load() >= 2 {
			return
		}
		select {
		case <-deadline:
			return
		case <-tick.C:
		}
	}
}

// holdBeforeExit lingers after the tally is written so the node's log
// shipper drains the final stdout burst while the pod still exists (and, in
// the CronJob, still pins its node via do-not-disrupt).
//
// Kubernetes sends exactly one SIGTERM per pod, so the rule is: the hold
// survives the FIRST termination signal the process ever receives and ends
// on the SECOND (local Ctrl-C twice still exits). The count comes from the
// single process-wide registration, so it is the same number on both paths:
//
//   - Truncated walk (deadline kill, eviction): the truncating SIGTERM was
//     signal #1; the next one ends the hold. A hold keyed on the cancelled
//     run context would return instantly here (the 2026-09-11 shape).
//   - Normal completion: no signal so far. An eviction that lands during the
//     hold is signal #1 and is absorbed — cutting the hold short would
//     recreate the same teardown race on the good-run path.
//
// Bounded by the pod's terminationGracePeriodSeconds, which the chart sets
// above this value.
func holdBeforeExit(ts *termSignals, hold time.Duration) {
	if hold <= 0 {
		return
	}
	ts.waitSecond(hold)
}

// exitCode maps a finished tally to the CLI contract: 0 is conclusive (a
// dry run that would repair is still conclusive — the tally carries the
// count); 1 covers errors, warnings, interrupts and empty runs. A run whose
// selection holds nobody, out of a population that has holders, is not an empty
// run: a small population can leave a shard with no one in it. It reads the
// counters, never the sample slices, so the tally alone decides.
func exitCode(out tallyReport) int {
	checked := out.Counters.Examined - out.Counters.SkippedNoLFID
	emptySelection := out.Run.Population > 0 && out.Counters.Examined == 0
	switch {
	case out.Counters.Errors > 0 || len(out.EnumerationWarnings) > 0 || out.Unchecked > 0 || !out.Run.WalkComplete:
		return 1
	case checked == 0 && !emptySelection:
		return 1
	default:
		return 0
	}
}

// errMessage renders an error for the tally; a nil error means the verdict
// came from classification, not a call, and must not panic the run.
func errMessage(err error) string {
	if err == nil {
		return "classification error"
	}
	return err.Error()
}

func buildRepairDeps(ctx context.Context) (repairDeps, error) {
	cdpBaseURL := os.Getenv(constants.CDPBaseURLEnvKey)
	cdpAudience := os.Getenv(constants.CDPAudienceEnvKey)
	if cdpBaseURL == "" || cdpAudience == "" {
		return repairDeps{}, fmt.Errorf("%s and %s must be set", constants.CDPBaseURLEnvKey, constants.CDPAudienceEnvKey)
	}

	auth0Tenant := os.Getenv(constants.Auth0TenantEnvKey)
	auth0Domain := os.Getenv(constants.Auth0DomainEnvKey)
	if auth0Domain == "" {
		if auth0Tenant == "" {
			return repairDeps{}, fmt.Errorf("%s or %s must be set", constants.Auth0DomainEnvKey, constants.Auth0TenantEnvKey)
		}
		auth0Domain = fmt.Sprintf("%s.auth0.com", auth0Tenant)
	}

	auth0Config := auth0.Config{Tenant: auth0Tenant, Domain: auth0Domain}
	managementTokens, err := auth0.NewM2MTokenManager(ctx, auth0Config)
	if err != nil {
		return repairDeps{}, fmt.Errorf("failed to create the Management API token manager: %w", err)
	}
	// The service M2M identity, audience-switched; the job has no client of
	// its own, so it shares the per-client CDP budget and must stay capped.
	cdpTokens, err := auth0.NewM2MTokenManagerForAudience(ctx, auth0Config, cdpAudience)
	if err != nil {
		return repairDeps{}, fmt.Errorf("failed to create the CDP token manager: %w", err)
	}
	writer, err := auth0.NewCDPMetadataRepairWriter(
		httpclient.Config{Timeout: 30 * time.Second, MaxRetries: 0},
		auth0.Config{Domain: auth0Domain, M2MTokenManager: managementTokens},
	)
	if err != nil {
		return repairDeps{}, fmt.Errorf("failed to create the metadata writer: %w", err)
	}

	walker := &holderwalk.Walker{
		HTTPClient: httpclient.NewClient(httpclient.Config{
			Timeout:    30 * time.Second,
			MaxRetries: 0,
		}),
		Domain: auth0Domain,
		Tokens: managementTokens,
	}
	return repairDeps{
		client: cdp.NewClient(cdp.Config{
			BaseURL:      strings.TrimSuffix(cdpBaseURL, "/"),
			TokenManager: cdpTokens,
		}),
		writer: writer,
		list: func(ctx context.Context) ([]holderUser, []string, error) {
			return walker.ListCDPUUIDHolders(ctx)
		},
	}, nil
}

// writeTally writes the tally to outPath (0600, unredacted) or, when unset,
// to stdout with identifiers redacted: stdout is the pod log stream, which
// has broader access and no per-record deletion path.
func writeTally(out tallyReport, outPath string, stdout io.Writer) error {
	if outPath == "" {
		out = out.redacted()
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode the tally: %w", err)
	}
	encoded = append(encoded, '\n')
	if outPath == "" {
		if stdout == nil {
			stdout = os.Stdout
		}
		_, err = stdout.Write(encoded)
		return err
	}
	// The tally carries unredacted identifiers. OpenFile's mode applies only
	// to a newly created file, so force 0600 on a reused path too.
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("failed to write the tally: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to restrict the tally permissions: %w", err)
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write the tally: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to write the tally: %w", err)
	}
	return nil
}

func main() {
	os.Exit(realMain())
}

// realMain carries the deferred signal cleanup; os.Exit in main would skip it.
func realMain() int {
	logging.InitCommandLogConfig()

	dryRun := flag.Bool("dry-run", true, "classify and tally only; zero writes")
	live := flag.Bool("live", false, "authorize live CAS writes (requires --dry-run=false)")
	ratePerMinute := flag.Int("rate", defaultRatePerMinute, "CDP calls per minute ceiling; every resolve and identity read takes one slot")
	limit := flag.Int("limit", 0, "examine at most N holders in walk order (0 = all; canary path — the newest N under desc)")
	noPrefilter := flag.Bool("no-prefilter", false, "resolve every holder; skip the stored-member pre-filter (audit mode)")
	outPath := flag.String("out", "", "write the JSON tally here (default stdout)")
	direction := flag.String("direction", directionAuto, "walk order: asc (oldest updated_at first), desc (newest first), or auto (alternates each shard cycle; daily when unsharded)")
	recent := flag.Int("recent", 0, "walk the N most recently updated holders first, whatever their shard (0 = none)")
	shards := flag.Int("shards", 1, "split the holders into N fixed slices and walk one per UTC day (1 = walk them all)")
	// The hold exists to protect the stdout->shipper path only, so its default
	// follows the sink: 60s when stdout is the tally sink (the CronJob), none
	// when --out names a file. An explicit --exit-hold overrides either; the
	// unset sentinel is exactly -1, so any other negative value is a usage
	// error rather than a silent fallback to the default.
	exitHold := flag.Duration("exit-hold", unsetExitHold, "linger after the tally is written so the log shipper drains it (default 60s with stdout, 0 with --out)")
	terminationPath := flag.String("termination-log", defaultTerminationPath, "also write a counters-only summary here (kubelet termination message; empty to disable)")
	flag.Parse()
	switch {
	case *exitHold == unsetExitHold:
		if *outPath == "" {
			*exitHold = defaultExitHold
		} else {
			*exitHold = 0
		}
	case *exitHold < 0:
		slog.Error("-exit-hold must be zero or positive", "got", *exitHold)
		return 2
	}

	ctx, signals := newTermSignals(context.Background())
	defer signals.stop()

	deps, err := buildRepairDeps(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "merge-repair setup failed", "error", err)
		return 2
	}
	code, err := run(ctx, deps, repairOptions{
		ratePerMinute:   *ratePerMinute,
		limit:           *limit,
		dryRun:          *dryRun,
		live:            *live,
		noPrefilter:     *noPrefilter,
		outPath:         *outPath,
		direction:       *direction,
		recent:          *recent,
		shards:          *shards,
		exitHold:        *exitHold,
		terminationPath: *terminationPath,
		signals:         signals,
	})
	if err != nil {
		slog.ErrorContext(ctx, "merge-repair failed", "error", err)
	}
	return code
}
