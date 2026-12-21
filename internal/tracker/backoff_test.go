package tracker

import (
	"testing"
	"time"
)

func TestErrorBackoffDelays(t *testing.T) {
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		if got := errorBackoff.Delay(i+1, nil); got != w*time.Second {
			t.Errorf("failure %d: %v, want %v", i+1, got, w*time.Second)
		}
	}
}
