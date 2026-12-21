package app

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-x/clock"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/aurimasniekis/go-playhead/internal/obs"
)

func TestPanickingJobKeepsItsSchedule(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 11, 15, 9, 0, 0, 0, time.UTC))
	var log strings.Builder
	a := &App{Clock: clk, Log: slog.New(slog.NewTextHandler(&log, nil)), Metrics: obs.NewMetrics("test")}
	runs := make(chan struct{}, 4)
	a.RegisterJob(Job{Name: "boom", Interval: time.Minute, RunAtStart: true, Run: func(context.Context) error {
		runs <- struct{}{}
		panic("boom")
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := a.startJobs(ctx)
	for i := range 2 {
		<-runs
		if err := clk.AwaitWaiters(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			clk.Advance(time.Minute)
		}
	}
	cancel()
	<-done
	if got := testutil.ToFloat64(a.Metrics.Jobs.WithLabelValues("boom", "error")); got != 2 {
		t.Fatalf("%v panics counted", got)
	}
	if !strings.Contains(log.String(), "job.panicked") {
		t.Fatal(log.String())
	}
}
