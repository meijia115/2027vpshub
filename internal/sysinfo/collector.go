package sysinfo

import (
	"context"
	"sync"
	"time"
)

const defaultCacheTTL = time.Second

// Collector serializes sampling, coalesces very short bursts with a tiny
// in-memory cache, and keeps only the latest baselines. It never starts a
// background poller, so idle cost is zero.
type Collector struct {
	mu       sync.Mutex
	reader   func(time.Time) (Snapshot, error)
	now      func() time.Time
	cacheTTL time.Duration
	cached   Snapshot
	cachedAt time.Time
	hasCache bool
}

// NewHostCollector builds the read-only collector used by the panel. On Linux
// it uses sysinfo(2), statfs(2), and files exposed through /sys.
func NewHostCollector() *Collector {
	reader := newDefaultReader()
	return newCollector(reader.snapshot, time.Now, defaultCacheTTL)
}

func newCollector(reader func(time.Time) (Snapshot, error), now func() time.Time, cacheTTL time.Duration) *Collector {
	if now == nil {
		now = time.Now
	}
	return &Collector{reader: reader, now: now, cacheTTL: cacheTTL}
}

// Sample returns a bounded-size snapshot. A short cache avoids duplicate
// syscalls when two dashboard tabs refresh together and prevents two nearly
// simultaneous requests from producing a meaningless tiny network interval.
func (c *Collector) Sample(ctx context.Context) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	current := c.now()
	if c.hasCache && c.cacheTTL > 0 && !current.Before(c.cachedAt) && current.Sub(c.cachedAt) < c.cacheTTL {
		return cloneSnapshot(c.cached), nil
	}
	snapshot, err := c.reader(current)
	if err != nil {
		return Snapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	snapshot.GeneratedAt = current.UTC().Format(time.RFC3339)
	snapshot.RefreshAfterSeconds = RefreshAfterSeconds
	if snapshot.Disks == nil {
		snapshot.Disks = make([]DiskInfo, 0)
	}
	c.cached = cloneSnapshot(snapshot)
	c.cachedAt = current
	c.hasCache = true
	return cloneSnapshot(snapshot), nil
}

func cloneSnapshot(snapshot Snapshot) Snapshot {
	cloned := snapshot
	cloned.Disks = append([]DiskInfo(nil), snapshot.Disks...)
	if cloned.Disks == nil {
		cloned.Disks = make([]DiskInfo, 0)
	}
	cloned.CPU.Percent = clonePointer(snapshot.CPU.Percent)
	cloned.CPU.Load1 = clonePointer(snapshot.CPU.Load1)
	cloned.CPU.Load5 = clonePointer(snapshot.CPU.Load5)
	cloned.CPU.Load15 = clonePointer(snapshot.CPU.Load15)
	cloned.Memory.Percent = clonePointer(snapshot.Memory.Percent)
	cloned.Network.RXBytesPerSecond = clonePointer(snapshot.Network.RXBytesPerSecond)
	cloned.Network.TXBytesPerSecond = clonePointer(snapshot.Network.TXBytesPerSecond)
	cloned.Network.SampledAt = clonePointer(snapshot.Network.SampledAt)
	cloned.System.UptimeSeconds = clonePointer(snapshot.System.UptimeSeconds)
	cloned.PublicIP.Address = clonePointer(snapshot.PublicIP.Address)
	return cloned
}

func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
