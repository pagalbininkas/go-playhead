package auth

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// pquerna/otp, which PlayHead used before go-x/auth/otp, is the oracle.
func TestTOTPMatchesPreviousImplementation(t *testing.T) {
	for _, account := range []string{"alice", "a.b_c-d@example.com"} {
		secret := []byte("12345678901234567890")
		key, err := totp.Generate(totp.GenerateOpts{Issuer: "PlayHead", AccountName: account, Secret: secret})
		if err != nil {
			t.Fatal(err)
		}
		if got := otpauthURL(account, key.Secret()); got != key.URL() {
			t.Errorf("URL %s, want %s", got, key.URL())
		}
	}

	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	now := time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC)
	for offset := -2; offset <= 2; offset++ {
		code, err := totp.GenerateCode(secret, now.Add(time.Duration(offset)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		step, ok := totpStep(secret, " "+code[:3]+" "+code[3:]+"\n", now)
		if want := offset >= -1 && offset <= 1; ok != want {
			t.Errorf("offset %d: accepted %v, want %v", offset, ok, want)
		}
		if ok && step != now.Unix()/30+int64(offset) {
			t.Errorf("offset %d: step %d", offset, step)
		}
	}
}
