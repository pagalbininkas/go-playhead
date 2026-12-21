// Package ids generates stable, prefixed, lexicographically sortable
// identifiers (prefix + "_" + 26-char lowercase ULID).
package ids

import (
	"strings"
	"time"

	"github.com/aurimasniekis/go-x/ulid"
)

// Prefixes for every identified entity. Prefixes are part of the public API
// contract and must never change once released.
const (
	User         = "usr"
	Session      = "ses"
	APIToken     = "tok"
	OIDCLink     = "oil"
	Request      = "req"
	Job          = "job"
	Audit        = "aud"
	Event        = "evt"
	Setting      = "set"
	Artist       = "art"
	Album        = "alb"
	Track        = "trk"
	Device       = "dev"
	PlayContext  = "ctx"
	Play         = "ply"
	Import       = "imp"
	OAuthClient  = "phc"
	OAuthGrant   = "oag"
	OAuthToken   = "oat"
	OAuthRequest = "oar"
)

// generator is shared by the whole process: ids of one millisecond increase
// in creation order, even when callers interleave times (a frozen clock and
// the real clock).
var generator = ulid.NewGenerator()

// New returns a new identifier with the given prefix.
func New(prefix string) string {
	return NewAt(prefix, time.Now())
}

// NewAt returns a new identifier whose time component is t. It panics when
// prefix is not a valid prefix or t is before the Unix epoch.
func NewAt(prefix string, t time.Time) string {
	id, err := generator.NewPrefixedAt(prefix, t)
	if err != nil {
		panic(err)
	}
	return id
}

// Valid reports whether s is a well-formed identifier with the given prefix.
func Valid(prefix, s string) bool {
	p, rest, ok := strings.Cut(s, "_")
	if !ok || p != prefix {
		return false
	}
	_, err := ulid.Parse(rest)
	return err == nil
}
