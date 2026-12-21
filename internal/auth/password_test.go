package auth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/argon2"
)

// unassigned is a code point that Unicode has not assigned.
const unassigned = string(rune(0x378))

// storedHash writes a hash the way PlayHead did before go-x/auth/password.
func storedHash(pw string, memory, passes uint32) string {
	salt := []byte("0123456789abcdef")
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=2$%s$%s", memory, passes,
		enc.EncodeToString(salt), enc.EncodeToString(argon2.IDKey([]byte(pw), salt, passes, memory, 2, 32)))
}

func TestExistingHashesStillVerify(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		memory   uint32
		rehash   bool
	}{
		{"current parameters", "correct horse battery staple", 64 * 1024, false},
		{"weaker parameters", "correct horse battery staple", 8 * 1024, true},
		{"shorter than today's minimum", "abc", 64 * 1024, false},
		// Accepted when it was set; verifying must not refuse it now.
		{"unassigned code point", "passphrase with " + unassigned + " inside", 64 * 1024, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := storedHash(tc.pw, tc.memory, 3)
			if ok, rehash := VerifyPassword(h, tc.pw); !ok || rehash != tc.rehash {
				t.Fatalf("ok %v rehash %v", ok, rehash)
			}
			if ok, _ := VerifyPassword(h, tc.pw+"x"); ok {
				t.Fatal("a wrong password verified")
			}
		})
	}
}

func TestHashPassword(t *testing.T) {
	h, err := HashPassword("ｆｕｌｌｗｉｄｔｈ password", 12)
	if err != nil {
		t.Fatal(err)
	}
	if ok, rehash := VerifyPassword(h, "fullwidth password"); !ok || rehash {
		t.Fatalf("NFKC form: ok %v rehash %v", ok, rehash)
	}
	// The minimum counts bytes, not characters.
	if _, err := HashPassword("éééééé", 12); err != nil {
		t.Fatalf("12 bytes refused: %v", err)
	}
	var short PasswordTooShortError
	if _, err := HashPassword("abc", 12); !errors.As(err, &short) {
		t.Fatalf("short: %v", err)
	}
	for _, bad := range []string{"invalid utf-8 \xff here", "unassigned " + unassigned + " here", "nul \x00 byte here"} {
		if _, err := HashPassword(bad, 12); !errors.Is(err, ErrPasswordInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
