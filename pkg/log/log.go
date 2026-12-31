// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package log

import (
	"context"
	"io"
	"log"
	"log/slog"
	"os"

	slogotel "github.com/remychantenay/slog-otel"
)

type ctxKey string

const (
	slogFields      ctxKey = "slog_fields"
	logLevelDefault        = slog.LevelDebug

	debug = "debug"
	warn  = "warn"
	info  = "info"

	priorityCritical = "critical"
)

type contextHandler struct {
	slog.Handler
}

// Handle adds contextual attributes to the Record before calling the underlying handler
func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if attrs, ok := ctx.Value(slogFields).([]slog.Attr); ok {
		for _, v := range attrs {
			r.AddAttrs(v)
		}
	}

	return h.Handler.Handle(ctx, r)
}

// AppendCtx adds an slog attribute to the provided context so that it will be
// included in any Record created with such context
func AppendCtx(parent context.Context, attr slog.Attr) context.Context {
	if parent == nil {
		parent = context.Background()
	}

	if v, ok := parent.Value(slogFields).([]slog.Attr); ok {
		newAttrs := make([]slog.Attr, len(v)+1)
		copy(newAttrs, v)
		newAttrs[len(v)] = attr
		return context.WithValue(parent, slogFields, newAttrs)
	}

	return context.WithValue(parent, slogFields, []slog.Attr{attr})
}

// InitStructureLogConfig sets the structured log behavior
func InitStructureLogConfig() {
	initDefaultLogger(os.Stdout, logLevelDefault)
}

// InitCommandLogConfig sets the structured log behavior for command-line jobs:
// records go to stderr, keeping stdout for the command's own output, and the
// level is info unless LOG_LEVEL says otherwise.
func InitCommandLogConfig() {
	initDefaultLogger(os.Stderr, slog.LevelInfo)
}

// initDefaultLogger installs the JSON handler writing to w as the slog default,
// using fallback when LOG_LEVEL names no level.
func initDefaultLogger(w io.Writer, fallback slog.Level) {

	// Resolve configuration BEFORE emitting any log record: until
	// slog.SetDefault is called, slog writes unformatted text to os.Stderr,
	// which Datadog parses as status:error.
	logLevel := os.Getenv("LOG_LEVEL")
	logOptions := &slog.HandlerOptions{}
	switch logLevel {
	case debug:
		logOptions.Level = slog.LevelDebug
	case warn:
		logOptions.Level = slog.LevelWarn
	case info:
		logOptions.Level = slog.LevelInfo
	default:
		logOptions.Level = fallback
	}

	addSourceBool := false
	if addSource := os.Getenv("LOG_ADD_SOURCE"); addSource == "true" || addSource == "false" {
		addSourceBool = addSource == "true"
	}
	logOptions.AddSource = addSourceBool

	var h slog.Handler = slog.NewJSONHandler(w, logOptions)
	log.SetFlags(log.Llongfile)

	// Wrap with slog-otel handler to add trace_id and span_id from context.
	//
	// NoBaggage is required: the OTEL_PROPAGATORS default includes baggage, so
	// otelhttp extracts client-supplied baggage into the request context, and
	// this handler would otherwise copy every member into each record —
	// letting a caller inject PII or shadow trusted fields such as status.
	//
	// NoTraceEvents is on: the handler otherwise copies every record and all
	// its attributes onto the active span, which exports log content to the
	// trace backend as well. That is a second sink with its own access model
	// and retention, and it silently doubles the blast radius of anything
	// sensitive that reaches a log line.
	otelHandler := slogotel.OtelHandler{Next: h, NoBaggage: true, NoTraceEvents: true}

	// Wrap with contextHandler to support context-based attributes
	logger := contextHandler{otelHandler}
	slog.SetDefault(slog.New(logger))

	slog.Info("logging configuration",
		"logLevel", logOptions.Level.Level().String(),
		"LOG_LEVEL", logLevel,
		"LOG_ADD_SOURCE", addSourceBool,
	)
}

// Priority creates a slog.Attr for error priority classification
func Priority(level string) slog.Attr {
	return slog.String("priority", level)
}

// PriorityCritical creates a slog.Attr for critical errors
// this is used to identify critical errors in the logs
// the ones that should be escalated to the team
func PriorityCritical() slog.Attr {
	return Priority(priorityCritical)
}
