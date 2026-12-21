// Package obs provides structured logging with secret redaction and
// request/job correlation, Prometheus metrics and health endpoints.
package obs

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"strings"

	"github.com/aurimasniekis/go-x/logger"
	"github.com/aurimasniekis/go-x/redact"
)

// Redacted replaces secret-looking values.
const Redacted = redact.Redacted

// sensitiveKeys are masked in log attributes, on top of redact's own.
var sensitiveKeys = []string{
	"token", "secret", "password", "passwd", "api_key", "apikey", "authorization",
	"cookie", "credential", "private_key", "access_key", "refresh",
}

// secretPatterns match common credential formats that might slip into log
// strings (error messages, URLs). A group named "secret" limits the mask.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`sk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`(?i)bot[0-9]{5,}:[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`(?i)(?:api[_-]?key|token|secret|password)=(?P<secret>[^&\s"']+)`),
	regexp.MustCompile(`(?:user|team)-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`xai-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{30,}`),
	regexp.MustCompile(`ph[ar]?_[a-z2-7]{8}_[A-Za-z0-9_-]{16,}`), // PlayHead API tokens, OAuth access and refresh tokens
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// textRedactor applies secretPatterns alone. It also covers text that is
// stored (audit details), so it does not follow redact's default rules.
var textRedactor = redact.New(redact.WithoutDefaults(), redact.WithPatterns(secretPatterns...))

// logRedactor is what log lines go through: PlayHead's patterns first, then
// redact's defaults, so a default rule cannot split a secret before
// PlayHead's pattern sees it.
var logRedactor = redact.New(
	redact.WithoutDefaults(), // added back below, after PlayHead's patterns
	redact.WithKeys(append(redact.DefaultKeys(), sensitiveKeys...)...),
	redact.WithKeySuffixes(redact.DefaultKeySuffixes()...),
	redact.WithExactKeys(redact.DefaultExactKeys()...),
	redact.WithPatterns(append(append([]*regexp.Regexp{}, secretPatterns...), redact.DefaultPatterns()...)...),
	redact.WithTokenPrefixes(append(redact.DefaultTokenPrefixes(), "ph_", "pha_", "phr_")...),
)

// RedactString masks secret-looking substrings.
func RedactString(s string) string { return textRedactor.Text(s) }

// normalizeAttr runs after logRedactor.
func normalizeAttr(_ []string, a slog.Attr) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindTime:
		if a.Key == slog.TimeKey {
			return slog.Time(a.Key, a.Value.Time().UTC())
		}
		// redact keeps times visible under a sensitive key; PlayHead does not.
		if logRedactor.IsSensitiveKey(a.Key) {
			return slog.String(a.Key, Redacted)
		}
	case slog.KindAny:
		if err, ok := a.Value.Any().(error); ok {
			return slog.String(a.Key, err.Error())
		}
	}
	return a
}

// NewLogger creates a logger with stable field names and redaction. format is
// "json" (default) or "text".
func NewLogger(w io.Writer, level slog.Level, format string) *slog.Logger {
	if format != "text" {
		format = "json"
	}
	log, _, err := logger.New(w, logger.Config{Level: level.String(), Format: format},
		logger.WithRedactor(logRedactor), logger.WithReplaceAttr(normalizeAttr), logger.WithService("playhead", ""))
	if err != nil {
		panic(err) // the level and format above are always valid
	}
	return log
}

// WithJob marks ctx as belonging to one background job run. Background log
// lines carry job and job_id where request lines carry request_id.
func WithJob(ctx context.Context, job, jobID string) context.Context {
	return logger.WithAttrs(ctx, slog.String("job", job), slog.String("job_id", jobID))
}

// WithRequestID stores a request ID on the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return logger.WithAttrs(ctx, slog.String(requestIDKey, id))
}

const requestIDKey = "request_id"

// RequestID returns the context request ID.
func RequestID(ctx context.Context) string {
	for _, a := range logger.Attrs(ctx) {
		if a.Key == requestIDKey {
			return a.Value.String()
		}
	}
	return ""
}

// ParseLevel parses debug|info|warn|error.
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
