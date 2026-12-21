package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aurimasniekis/go-x/auth/password"
	"golang.org/x/text/unicode/norm"
)

// hasher makes and verifies argon2id PHC hashes with 64 MiB, 3 passes and 2
// threads, at most four at a time. Hashes with other parameters are replaced
// on the next successful login. The length rules are PlayHead's own
// (NormalizePassword counts bytes), so the hasher's minimum is out of the way.
var hasher = newHasher()

func newHasher() *password.Hasher {
	h, err := password.New(password.WithMinLength(1), password.WithMaxBytes(PasswordMaxBytes), password.WithConcurrency(4))
	if err != nil {
		panic(err) // constant options
	}
	return h
}

// PasswordMaxBytes bounds password input; longer input is rejected, never truncated.
const PasswordMaxBytes = 1024

// Password errors (safe to show to users).
var (
	ErrPasswordTooLong = fmt.Errorf("password must be at most %d bytes", PasswordMaxBytes)
	ErrPasswordInvalid = errors.New("password contains invalid characters")
)

// PasswordTooShortError reports the configured minimum length.
type PasswordTooShortError struct{ Min int }

func (e PasswordTooShortError) Error() string {
	return fmt.Sprintf("password must be at least %d bytes", e.Min)
}

// NormalizePassword applies NFKC and enforces the byte-length bounds. There
// are no composition rules.
func NormalizePassword(pw string, minBytes int) (string, error) {
	if strings.ContainsRune(pw, 0) {
		return "", ErrPasswordInvalid
	}
	n := norm.NFKC.String(pw)
	switch {
	case len(n) < minBytes:
		return "", PasswordTooShortError{Min: minBytes}
	case len(n) > PasswordMaxBytes:
		return "", ErrPasswordTooLong
	}
	return n, nil
}

// HashPassword returns a PHC-format argon2id hash.
func HashPassword(pw string, minBytes int) (string, error) {
	n, err := NormalizePassword(pw, minBytes)
	if err != nil {
		return "", err
	}
	h, err := hasher.Hash(context.Background(), n)
	if errors.Is(err, password.ErrInvalidCharacters) {
		// Invalid UTF-8 or an unassigned code point.
		return "", ErrPasswordInvalid
	}
	return h, err
}

// VerifyPassword checks pw against hash in constant time. needsRehash is true
// when the stored parameters differ from the current ones.
func VerifyPassword(hash, pw string) (ok, needsRehash bool) {
	ok, needsRehash, err := hasher.Verify(context.Background(), hash, pw)
	if err != nil {
		return false, false
	}
	return ok, needsRehash
}

// VerifyDummy spends the same work as a real verification so response time
// does not reveal whether an account exists.
func VerifyDummy(pw string) {
	hasher.VerifyDummy(context.Background(), pw)
}
