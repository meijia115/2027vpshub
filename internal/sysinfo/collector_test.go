package sysinfo

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSnapshot(value float64) Snapshot {
	address := "203.0.113.10"
	uptime := uint64(42)
	sampledAt := "2026-12-17T10:00:00Z"
	return Snapshot{
		CPU: CPUInfo{State: StateOK, Percent: floatPointer(value), Cores: 2},
		Memory: MemoryInfo{
			State:          StateOK,
			TotalBytes:     1000,
			UsedBytes:      400,
			AvailableBytes: 600,
			Percent:        floatPointer(40),
			Swap:           SwapInfo{State: SwapOK, TotalBytes: 100, UsedBytes: 20, Percent: 20},
		},
		Disks: []DiskInfo{{Mount: "/", State: StateOK, TotalBytes: 1000, UsedBytes: 200, AvailableBytes: 800, Percent: floatPointer(20)}},
		Network: NetworkInfo{
			State: StateOK, RXBytesPerSecond: floatPointer(12.5), TXBytesPerSecond: floatPointer(3.5), SampledAt: &sampledAt,
		},
		System:   SystemInfo{State: StateOK, Architecture: "amd64", UptimeSeconds: &uptime},
		PublicIP: PublicIPInfo{State: PublicIPOK, Address: &address},
	}
}

func TestCollectorStampsCachesAndDeepCopies(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var calls int
	collector := newCollector(func(time.Time) (Snapshot, error) {
		calls++
		return testSnapshot(float64(calls)), nil
	}, func() time.Time { return now }, time.Second)

	first, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("first Sample: %v", err)
	}
	if calls != 1 || first.GeneratedAt != now.Format(time.RFC3339) || first.RefreshAfterSeconds != RefreshAfterSeconds {
		t.Fatalf("first sample metadata wrong: calls=%d snapshot=%+v", calls, first)
	}
	first.CPU.Percent = floatPointer(999)
	first.Disks[0].Mount = "/mutated"
	first.Network.SampledAt = nil
	first.PublicIP.Address = nil

	now = now.Add(500 * time.Millisecond)
	second, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("cached Sample: %v", err)
	}
	if calls != 1 {
		t.Fatalf("within TTL reader calls = %d, want 1", calls)
	}
	requireFloatPointer(t, "cached CPU percent", second.CPU.Percent, 1)
	if second.Disks[0].Mount != "/" || second.Network.SampledAt == nil || *second.Network.SampledAt != "2026-12-17T10:00:00Z" || second.PublicIP.Address == nil {
		t.Fatalf("caller mutation leaked into cached snapshot: %+v", second)
	}
	if second.GeneratedAt != now.Format(time.RFC3339) {
		t.Fatalf("cached generated_at = %q, want original sample time", second.GeneratedAt)
	}

	now = now.Add(time.Second)
	third, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("expired Sample: %v", err)
	}
	if calls != 2 {
		t.Fatalf("after TTL reader calls = %d, want 2", calls)
	}
	requireFloatPointer(t, "new CPU percent", third.CPU.Percent, 2)
	if third.GeneratedAt != now.Format(time.RFC3339) {
		t.Fatalf("expired cache generated_at = %q", third.GeneratedAt)
	}
}

func TestCollectorDisablesCacheAndNormalizesNilDisks(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var calls int
	collector := newCollector(func(time.Time) (Snapshot, error) {
		calls++
		return Snapshot{CPU: CPUInfo{State: StateUnavailable}}, nil
	}, func() time.Time { return now }, 0)
	first, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	_, _ = collector.Sample(context.Background())
	if calls != 2 {
		t.Fatalf("zero TTL reader calls = %d, want 2", calls)
	}
	if first.Disks == nil || len(first.Disks) != 0 {
		t.Fatalf("nil disks were not normalized to an empty slice: %#v", first.Disks)
	}
}

func TestCollectorDoesNotCacheErrorsAndHonorsCancellation(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var calls int
	collector := newCollector(func(time.Time) (Snapshot, error) {
		calls++
		if calls == 1 {
			return Snapshot{}, errors.New("collector read failed")
		}
		return testSnapshot(10), nil
	}, func() time.Time { return now }, time.Hour)

	if _, err := collector.Sample(context.Background()); err == nil {
		t.Fatal("first sample error was swallowed")
	}
	second, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("second Sample: %v", err)
	}
	if calls != 2 || second.CPU.Percent == nil {
		t.Fatalf("errors must not populate the cache: calls=%d snapshot=%+v", calls, second)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := collector.Sample(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Sample error = %v, want context.Canceled", err)
	}
	if calls != 2 {
		t.Fatalf("canceled request still called the reader: calls=%d", calls)
	}
}

func TestCollectorNilContextUsesBackground(t *testing.T) {
	collector := newCollector(func(time.Time) (Snapshot, error) { return testSnapshot(20), nil }, nil, time.Second)
	snapshot, err := collector.Sample(nil)
	if err != nil || snapshot.CPU.Percent == nil {
		t.Fatalf("nil context Sample = %+v, err=%v", snapshot, err)
	}
}

func TestCollectorConcurrentSamplingIsSafeAndCoalesced(t *testing.T) {
	var calls atomic.Int64
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var clockSeconds atomic.Int64
	now := func() time.Time {
		return base.Add(time.Duration(clockSeconds.Load()) * time.Second)
	}
	collector := newCollector(func(time.Time) (Snapshot, error) {
		calls.Add(1)
		return testSnapshot(25), nil
	}, now, time.Second)

	const goroutines = 24
	const iterations = 40
	var wait sync.WaitGroup
	wait.Add(goroutines)
	errs := make(chan error, goroutines)
	for worker := 0; worker < goroutines; worker++ {
		go func(id int) {
			defer wait.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				if id == 0 && iteration%5 == 0 {
					clockSeconds.Add(1)
				}
				snapshot, err := collector.Sample(context.Background())
				if err != nil {
					errs <- err
					return
				}
				if snapshot.CPU.Percent == nil || *snapshot.CPU.Percent != 25 || snapshot.GeneratedAt == "" {
					errs <- errors.New("invalid concurrent snapshot")
					return
				}
				// Mutate caller-owned values to catch shared-cache aliasing.
				*snapshot.CPU.Percent = float64(id)
				snapshot.Disks[0].Mount = "/caller-owned"
			}
		}(worker)
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Sample failed: %v", err)
	}
	if calls.Load() < 1 || calls.Load() >= int64(goroutines*iterations) {
		t.Fatalf("cache did not coalesce concurrent requests: reader calls=%d", calls.Load())
	}
}

func TestNewHostCollectorWorksOnCurrentPlatform(t *testing.T) {
	collector := NewHostCollector()
	if collector == nil {
		t.Fatal("NewHostCollector returned nil")
	}
	snapshot, err := collector.Sample(context.Background())
	if err != nil {
		t.Fatalf("host collector Sample: %v", err)
	}
	if snapshot.RefreshAfterSeconds != RefreshAfterSeconds || snapshot.GeneratedAt == "" {
		t.Fatalf("host collector did not stamp metadata: %+v", snapshot)
	}
	if snapshot.Disks == nil {
		t.Fatal("host collector returned nil disks instead of a JSON list")
	}
}
