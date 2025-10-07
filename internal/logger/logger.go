package logger

import (
	"context"
	"log/slog"
)

type Logger struct {
	targets []*slog.Logger
}

func New(targets ...*slog.Logger) *Logger {
	filtered := make([]*slog.Logger, 0, len(targets))
	for _, t := range targets {
		if t != nil {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) == 0 {
		filtered = append(filtered, slog.Default())
	}
	return &Logger{targets: filtered}
}

func (l *Logger) Info(ctx context.Context, msg string, args ...any) {
	for _, t := range l.targets {
		t.InfoContext(ctx, msg, args...)
	}
}

func (l *Logger) Warn(ctx context.Context, msg string, args ...any) {
	for _, t := range l.targets {
		t.WarnContext(ctx, msg, args...)
	}
}

func (l *Logger) Error(ctx context.Context, msg string, args ...any) {
	for _, t := range l.targets {
		t.ErrorContext(ctx, msg, args...)
	}
}
