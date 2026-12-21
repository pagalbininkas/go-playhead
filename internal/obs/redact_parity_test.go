package obs

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The redaction PlayHead had before it moved to go-x/redact, kept as the
// oracle: what it masked must stay masked.
var legacyKeys = []string{
	"token", "secret", "password", "passwd", "api_key", "apikey", "authorization",
	"cookie", "credential", "private_key", "access_key", "refresh",
}

var legacyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`sk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`(?i)bot[0-9]{5,}:[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password)=([^&\s"']+)`),
	regexp.MustCompile(`(?:user|team)-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`xai-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{30,}`),
	regexp.MustCompile(`ph[ar]?_[a-z2-7]{8}_[A-Za-z0-9_-]{16,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

func legacyRedact(s string) string {
	for _, re := range legacyPatterns {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			if i := strings.IndexByte(m, '='); i > 0 && re == legacyPatterns[3] {
				return m[:i+1] + Redacted
			}
			return Redacted
		})
	}
	return s
}

// samples are free text, each with the part that must not survive.
var samples = []struct{ text, secret string }{
	{"call failed: Bearer abcdefghijklmnop", "abcdefghijklmnop"},
	{"BEARER abc.def~ghi+jkl/mno=", "abc.def~ghi"},
	{"key sk-ant-api03-AAAAAAAAAAAA rejected", "AAAAAAAAAAAA"},
	{"sk-proj-BBBBBBBBBBBB", "BBBBBBBBBBBB"},
	{"url /bot123456:CCCCCCCCCCCCCCCCCCCCCC/send", "CCCCCCCCCCCCCCCCCCCC"},
	{"GET /x?api_key=hunter2&n=1", "hunter2"},
	{"apikey=hunter2 token=s3cr3t<x password=pa:ss;word", "s3cr3t<x"},
	{"client_secret=abc<def>ghi", "def>ghi"},
	{"user-DDDDDDDDDDDDDDDDDDDDDD", "DDDDDDDDDDDD"},
	{"ghp_EEEEEEEEEEEEEEEEEEEEEE", "EEEEEEEEEEEE"},
	{"xai-FFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFF"},
	{"AIzaGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG", "GGGGGGGGGGGG"},
	{"ph_abcdefgh_0123456789abcdefghij", "0123456789abcdef"},
	{"xph_abcdefgh_0123456789abcdefghij", "0123456789abcdef"},
	{"pha_abcdefgh_0123456789-AKIA0123456789ABCDEF", "0123456789"},
	{"phr_abcdefgh_HHHHHHHHHHHHHHHHHHHH", "HHHHHHHHHHHH"},
	{"-----BEGIN RSA PRIVATE KEY-----\nIIIIIIIIIIII\n-----END RSA PRIVATE KEY-----", "IIIIIIIIIIII"},
}

// Stored text (audit details) is redacted exactly as before.
func TestRedactStringUnchanged(t *testing.T) {
	texts := []string{"", "plain text", `{"error":"Authorization: x","url":"https://u:p@host/?code=1"}`, "token_count=3"}
	for _, s := range samples {
		texts = append(texts, s.text, `{"v":`+mustJSON(s.text)+"}")
	}
	for _, s := range texts {
		if got, want := RedactString(s), legacyRedact(s); got != want {
			t.Errorf("RedactString(%q) = %q, want %q", s, got, want)
		}
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func logged(format string, args ...any) string {
	var b bytes.Buffer
	NewLogger(&b, slog.LevelInfo, format).Info("m", args...)
	return b.String()
}

func TestLogRedactionParity(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		for _, s := range samples {
			if strings.Contains(legacyRedact(s.text), s.secret) {
				t.Fatalf("the sample %q was not masked before", s.text)
			}
			for name, out := range map[string]string{
				"message": func() string {
					var b bytes.Buffer
					NewLogger(&b, slog.LevelInfo, format).Info(s.text)
					return b.String()
				}(),
				"string": logged(format, "note", s.text),
				"error":  logged(format, "err", errors.New(s.text)),
				"group":  logged(format, slog.Group("g", "note", s.text)),
			} {
				if strings.Contains(out, s.secret) {
					t.Errorf("%s %s %q leaked: %s", format, name, s.text, out)
				}
			}
		}
		const secret = "JJJJJJJJ"
		for _, k := range legacyKeys {
			for _, key := range []string{k, strings.ToUpper(k), "spotify_" + k, k + "_value"} {
				for name, v := range map[string]any{
					"string": secret, "error": errors.New(secret), "bytes": []byte(secret),
					"struct": struct{ V string }{secret}, "time": time.Date(1999, 1, 2, 3, 4, 5, 0, time.UTC),
				} {
					out := logged(format, key, v)
					if !strings.Contains(out, Redacted) || strings.Contains(out, secret) || strings.Contains(out, "1999") {
						t.Errorf("%s key %q (%s) not masked: %s", format, key, name, out)
					}
				}
				if out := logged(format, key, 4217); !strings.Contains(out, "4217") {
					t.Errorf("%s key %q: numbers stay visible: %s", format, key, out)
				}
			}
		}
	}
}

// PlayHead's tokens are masked by prefix even when they do not have the
// usual shape.
func TestTokenPrefixes(t *testing.T) {
	for _, p := range []string{"ph_", "pha_", "phr_"} {
		if out := logged("json", "note", p+"ZZZZZZZZZZZZZZZZZZZZ"); strings.Contains(out, "ZZZZ") {
			t.Errorf("%s leaked: %s", p, out)
		}
	}
}
