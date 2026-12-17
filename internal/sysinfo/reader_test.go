package sysinfo

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

type fakeDirEntry struct {
	name string
}

func (e fakeDirEntry) Name() string               { return e.name }
func (e fakeDirEntry) IsDir() bool                { return false }
func (e fakeDirEntry) Type() fs.FileMode          { return fs.ModeSymlink }
func (e fakeDirEntry) Info() (fs.FileInfo, error) { return nil, errors.New("not implemented") }

type fakeFileInfo struct {
	name string
}

func (i fakeFileInfo) Name() string       { return i.name }
func (i fakeFileInfo) Size() int64        { return 0 }
func (i fakeFileInfo) Mode() fs.FileMode  { return fs.ModeSymlink }
func (i fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (i fakeFileInfo) IsDir() bool        { return false }
func (i fakeFileInfo) Sys() any           { return nil }

// fakeHost supplies only the data sources the portable reader consumes. The
// default layout models the installed unit: /proc/stat and /proc/meminfo are
// hidden by ProcSubset=pid, while sysinfo(2), statfs(2) and /sys remain usable.
type fakeHost struct {
	files      map[string]string
	fileErrors map[string]error
	dirError   error
	netNames   []string
	physical   map[string]bool
	info       platformSysinfo
	infoErr    error
	stats      platformStatfs
	statsErr   error
	cores      int
	arch       string
}

func newFakeHost() *fakeHost {
	host := &fakeHost{
		files: map[string]string{
			procSelfCgroupPath:      "0::/system.slice/vpshub.service\n",
			cgroupCPUStatPath:       "usage_usec 10000000\n",
			cgroupMemoryCurrentPath: "400000000\n",
			cgroupMemoryStatPath:    "anon 300000000\ninactive_file 50000000\n",
		},
		fileErrors: make(map[string]error),
		physical:   make(map[string]bool),
		info: platformSysinfo{
			Uptime:    90061,
			Loads:     [3]uint64{32768, 16384, 8192},
			TotalRAM:  1 << 30,
			FreeRAM:   200 << 20,
			BufferRAM: 20 << 20,
			Unit:      1,
		},
		stats: platformStatfs{Bsize: 4096, Blocks: 100000, Bavail: 80000},
		cores: 2,
		arch:  "amd64",
	}
	host.setInterface("eth0", 1, "up", 1_000_000, 500_000, true)
	return host
}

func (h *fakeHost) setInterface(name string, interfaceType int, operState string, rx, tx uint64, physical bool) {
	if !containsString(h.netNames, name) {
		h.netNames = append(h.netNames, name)
	}
	base := path.Join(sysClassNetPath, name)
	h.files[path.Join(base, "type")] = fmt.Sprintf("%d\n", interfaceType)
	h.files[path.Join(base, "operstate")] = operState + "\n"
	h.files[path.Join(base, "statistics", "rx_bytes")] = fmt.Sprintf("%d\n", rx)
	h.files[path.Join(base, "statistics", "tx_bytes")] = fmt.Sprintf("%d\n", tx)
	if physical {
		h.physical[name] = true
	} else {
		delete(h.physical, name)
	}
}

func (h *fakeHost) readFile(path string) ([]byte, error) {
	if err := h.fileErrors[path]; err != nil {
		return nil, err
	}
	value, ok := h.files[path]
	if !ok {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	return []byte(value), nil
}

func (h *fakeHost) ops() platformOps {
	return platformOps{
		readFile: h.readFile,
		readDir: func(path string) ([]os.DirEntry, error) {
			if path != sysClassNetPath {
				return nil, fs.ErrNotExist
			}
			if h.dirError != nil {
				return nil, h.dirError
			}
			entries := make([]os.DirEntry, 0, len(h.netNames))
			for _, name := range h.netNames {
				entries = append(entries, fakeDirEntry{name: name})
			}
			return entries, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			prefix := sysClassNetPath + "/"
			if strings.HasPrefix(path, prefix) && strings.HasSuffix(path, "/device") {
				name := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/device")
				if h.physical[name] {
					return fakeFileInfo{name: "device"}, nil
				}
			}
			return nil, fs.ErrNotExist
		},
		sysinfo: func() (platformSysinfo, error) {
			if h.infoErr != nil {
				return platformSysinfo{}, h.infoErr
			}
			return h.info, nil
		},
		statfs: func(string) (platformStatfs, error) {
			if h.statsErr != nil {
				return platformStatfs{}, h.statsErr
			}
			return h.stats, nil
		},
		numCPU: func() int { return h.cores },
		arch:   h.arch,
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func requireFloatPointer(t *testing.T, name string, value *float64, want float64) {
	t.Helper()
	if value == nil {
		t.Fatalf("%s is nil, want %v", name, want)
	}
	if math.Abs(*value-want) > 1e-6 {
		t.Fatalf("%s = %v, want %v", name, *value, want)
	}
}

func requireZeroRates(t *testing.T, network NetworkInfo) {
	t.Helper()
	if network.RXBytesPerSecond != nil || network.TXBytesPerSecond != nil {
		t.Fatalf("sampling/reset network exposed a rate: %+v", network)
	}
}

func TestSnapshotReaderUsesSandboxSafeInterfacesAndDeltaSamples(t *testing.T) {
	host := newFakeHost()
	reader := newSnapshotReader(host.ops())
	start := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	first, err := reader.snapshot(start)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if first.CPU.State != StateSampling || first.CPU.Percent != nil || first.CPU.Cores != 2 {
		t.Fatalf("first CPU sample should be sampling with core count: %+v", first.CPU)
	}
	requireFloatPointer(t, "load1", first.CPU.Load1, 0.5)
	requireFloatPointer(t, "load5", first.CPU.Load5, 0.25)
	requireFloatPointer(t, "load15", first.CPU.Load15, 0.125)
	if first.System.State != StateOK || first.System.Architecture != "amd64" || first.System.UptimeSeconds == nil || *first.System.UptimeSeconds != 90061 {
		t.Fatalf("system info unexpected: %+v", first.System)
	}

	// /proc/meminfo and /proc/stat are absent in the fake sandbox. Memory comes
	// from sysinfo(2) plus host-visible cgroup v2 working-set accounting.
	if first.Memory.State != StateWarning || first.Memory.HighUsage || first.Memory.Percent == nil {
		t.Fatalf("missing Swap should warn without claiming high memory: %+v", first.Memory)
	}
	if first.Memory.TotalBytes != 1<<30 || first.Memory.UsedBytes != 350_000_000 || first.Memory.AvailableBytes != 1<<30-350_000_000 {
		t.Fatalf("unexpected memory bytes: %+v", first.Memory)
	}
	requireFloatPointer(t, "memory percent", first.Memory.Percent, 350_000_000/float64(1<<30)*100)
	if first.Memory.Swap.State != SwapMissing || first.Memory.Swap.TotalBytes != 0 {
		t.Fatalf("zero SwapTotal should be missing: %+v", first.Memory.Swap)
	}
	if len(first.Disks) != 1 {
		t.Fatalf("disk count = %d, want 1", len(first.Disks))
	}
	disk := first.Disks[0]
	if disk.Mount != "/" || disk.State != StateOK || disk.TotalBytes != 409_600_000 || disk.AvailableBytes != 327_680_000 || disk.UsedBytes != 81_920_000 {
		t.Fatalf("unexpected root disk: %+v", disk)
	}
	requireFloatPointer(t, "disk percent", disk.Percent, 20)
	if first.Network.State != StateSampling {
		t.Fatalf("first network sample state = %q, want sampling", first.Network.State)
	}
	requireZeroRates(t, first.Network)
	if first.Network.SampledAt == nil || *first.Network.SampledAt != start.Format(time.RFC3339) {
		t.Fatalf("first network sampled_at = %v", first.Network.SampledAt)
	}
	if first.PublicIP.State != PublicIPDisabled || first.PublicIP.Address != nil {
		t.Fatalf("public IP must be privacy-preserving placeholder: %+v", first.PublicIP)
	}

	secondAt := start.Add(5 * time.Second)
	host.files[cgroupCPUStatPath] = "usage_usec 13000000\n"
	host.setInterface("eth0", 1, "up", 1_050_000, 525_000, true)
	second, err := reader.snapshot(secondAt)
	if err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	if second.CPU.State != StateOK {
		t.Fatalf("second CPU state = %q, want ok", second.CPU.State)
	}
	requireFloatPointer(t, "CPU percent", second.CPU.Percent, 30)
	if second.Network.State != StateOK {
		t.Fatalf("second network state = %q, want ok", second.Network.State)
	}
	requireFloatPointer(t, "rx bytes/sec", second.Network.RXBytesPerSecond, 10_000)
	requireFloatPointer(t, "tx bytes/sec", second.Network.TXBytesPerSecond, 5_000)
	if second.Network.SampledAt == nil || *second.Network.SampledAt != secondAt.Format(time.RFC3339) {
		t.Fatalf("network sampled_at = %v, want %s", second.Network.SampledAt, secondAt.Format(time.RFC3339))
	}

	thirdAt := secondAt.Add(5 * time.Second)
	host.files[cgroupCPUStatPath] = "usage_usec 22500000\n"
	host.setInterface("eth0", 1, "up", 1_070_000, 535_000, true)
	third, err := reader.snapshot(thirdAt)
	if err != nil {
		t.Fatalf("third snapshot: %v", err)
	}
	if third.CPU.State != StateWarning {
		t.Fatalf("95%% CPU state = %q, want warning", third.CPU.State)
	}
	requireFloatPointer(t, "high CPU percent", third.CPU.Percent, 95)
	requireFloatPointer(t, "second rx bytes/sec", third.Network.RXBytesPerSecond, 4_000)
	requireFloatPointer(t, "second tx bytes/sec", third.Network.TXBytesPerSecond, 2_000)
}

func TestSnapshotReaderPrefersMeminfoAndProcStatThenResetsOnSourceSwitch(t *testing.T) {
	host := newFakeHost()
	host.files[procMeminfoPath] = "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapTotal: 1048576 kB\nSwapFree: 786432 kB\n"
	host.files[procStatPath] = "cpu 100 0 0 900 0 0 0 0\n"
	reader := newSnapshotReader(host.ops())
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	first, _ := reader.snapshot(now)
	if first.Memory.State != StateOK || first.Memory.HighUsage {
		t.Fatalf("meminfo memory should be healthy with healthy Swap: %+v", first.Memory)
	}
	if first.Memory.TotalBytes != 1<<30 || first.Memory.UsedBytes != 1<<29 || first.Memory.Swap.UsedBytes != 1<<28 || first.Memory.Swap.Percent != 25 {
		t.Fatalf("meminfo should win over sysinfo/cgroup: %+v", first.Memory)
	}
	requireFloatPointer(t, "memory percent", first.Memory.Percent, 50)
	if first.CPU.State != StateSampling {
		t.Fatalf("first proc/stat sample state = %q, want sampling", first.CPU.State)
	}

	now = now.Add(time.Second)
	host.files[procStatPath] = "cpu 110 0 0 990 0 0 0 0\n"
	host.files[cgroupCPUStatPath] = "usage_usec 19000000\n"
	fromProc, _ := reader.snapshot(now)
	if fromProc.CPU.State != StateOK {
		t.Fatalf("proc/stat second state = %q, want ok", fromProc.CPU.State)
	}
	requireFloatPointer(t, "proc/stat CPU percent", fromProc.CPU.Percent, 10)

	// Losing /proc/stat is a source change, never a bogus delta across sources.
	delete(host.files, procStatPath)
	host.setInterface("eth0", 1, "up", 1_050_000, 525_000, true)
	now = now.Add(time.Second)
	switching, _ := reader.snapshot(now)
	if switching.CPU.State != StateSampling || switching.CPU.Percent != nil {
		t.Fatalf("source switch should return sampling: %+v", switching.CPU)
	}
	now = now.Add(time.Second)
	host.files[cgroupCPUStatPath] = "usage_usec 20000000\n"
	fromCgroup, _ := reader.snapshot(now)
	if fromCgroup.CPU.State != StateOK || fromCgroup.CPU.Percent == nil {
		t.Fatalf("cgroup fallback did not produce usage after baseline: %+v", fromCgroup.CPU)
	}
	// 1,000,000 usec over 1 second on two cores = 50%.
	requireFloatPointer(t, "cgroup CPU percent", fromCgroup.CPU.Percent, 50)
}

func TestSnapshotReaderRejectsPrivateCgroupRootAndFallsBackSafely(t *testing.T) {
	host := newFakeHost()
	host.files[procSelfCgroupPath] = "0::/\n"
	host.info.FreeRAM = 50 << 20
	host.info.BufferRAM = 10 << 20
	host.info.TotalSwap = 1 << 30
	host.info.FreeSwap = 1 << 30
	reader := newSnapshotReader(host.ops())
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	first, _ := reader.snapshot(now)
	if first.CPU.State != StateUnavailable || first.CPU.Percent != nil {
		t.Fatalf("cgroup root in a private namespace must not be used as host CPU: %+v", first.CPU)
	}
	if first.Memory.State != StateWarning || !first.Memory.HighUsage || first.Memory.Swap.State != SwapOK {
		t.Fatalf("expected conservative sysinfo memory fallback with high usage: %+v", first.Memory)
	}
	if first.Memory.TotalBytes != 1<<30 || first.Memory.AvailableBytes != 60<<20 || first.Memory.UsedBytes != (1<<30)-(60<<20) {
		t.Fatalf("sysinfo fallback bytes unexpected: %+v", first.Memory)
	}
	requireFloatPointer(t, "fallback memory percent", first.Memory.Percent, float64((1<<30)-(60<<20))/float64(1<<30)*100)

	// Host-visible cgroup data becomes usable again when the process is in a
	// non-root service cgroup, as it is with the installed unit.
	host.files[procSelfCgroupPath] = "0::/system.slice/vpshub.service\n"
	now = now.Add(time.Second)
	start, _ := reader.snapshot(now)
	if start.CPU.State != StateSampling {
		t.Fatalf("new cgroup source should start sampling, got %+v", start.CPU)
	}
	now = now.Add(time.Second)
	host.files[cgroupCPUStatPath] = "usage_usec 11000000\n"
	next, _ := reader.snapshot(now)
	if next.CPU.State != StateOK {
		t.Fatalf("host-visible cgroup CPU should work, got %+v", next.CPU)
	}
	requireFloatPointer(t, "cgroup CPU after guard", next.CPU.Percent, 50)
}

func TestSnapshotReaderNetworkResetInterfaceChangeAndVirtualExclusion(t *testing.T) {
	host := newFakeHost()
	reader := newSnapshotReader(host.ops())
	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	_, _ = reader.snapshot(now)

	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 1_050_000, 525_000, true)
	valid, _ := reader.snapshot(now)
	if valid.Network.State != StateOK {
		t.Fatalf("initial network delta unexpectedly failed: %+v", valid.Network)
	}
	requireFloatPointer(t, "rx valid", valid.Network.RXBytesPerSecond, 10_000)
	requireFloatPointer(t, "tx valid", valid.Network.TXBytesPerSecond, 5_000)

	// A driver reset lowers rx while tx still rises. Neither counter may yield
	// a negative rate, and both must restart from the current values.
	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 100, 530_000, true)
	reset, _ := reader.snapshot(now)
	if reset.Network.State != StateSampling {
		t.Fatalf("counter reset state = %q, want sampling", reset.Network.State)
	}
	requireZeroRates(t, reset.Network)
	if reset.Network.SampledAt == nil {
		t.Fatal("sampling baseline did not include its sample time")
	}

	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 600, 530_050, true)
	recovered, _ := reader.snapshot(now)
	if recovered.Network.State != StateOK {
		t.Fatalf("network after reset should recover: %+v", recovered.Network)
	}
	requireFloatPointer(t, "rx after reset", recovered.Network.RXBytesPerSecond, 100)
	requireFloatPointer(t, "tx after reset", recovered.Network.TXBytesPerSecond, 10)

	// A virtual bridge often mirrors the same packets as its physical port.
	// When a physical uplink exists, only physical NICs participate in rates.
	host.setInterface("docker0", 1, "up", 999_999_999_999, 999_999_999_999, false)
	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 1100, 530_100, true)
	onlyPhysical, _ := reader.snapshot(now)
	if onlyPhysical.Network.State != StateOK {
		t.Fatalf("virtual bridge changed baseline unexpectedly: %+v", onlyPhysical.Network)
	}
	requireFloatPointer(t, "rx physical only", onlyPhysical.Network.RXBytesPerSecond, 100)
	requireFloatPointer(t, "tx physical only", onlyPhysical.Network.TXBytesPerSecond, 10)

	host.setInterface("eth1", 1, "up", 5_000_000, 2_000_000, true)
	now = now.Add(5 * time.Second)
	interfaceAdded, _ := reader.snapshot(now)
	if interfaceAdded.Network.State != StateSampling {
		t.Fatalf("interface set change state = %q, want sampling", interfaceAdded.Network.State)
	}
	requireZeroRates(t, interfaceAdded.Network)
	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 1600, 530_150, true) // +500 bytes each
	host.setInterface("eth1", 1, "up", 5_000_000, 2_000_000, true)
	rebaselined, _ := reader.snapshot(now)
	if rebaselined.Network.State != StateOK {
		t.Fatalf("multi-NIC delta should work: %+v", rebaselined.Network)
	}
	requireFloatPointer(t, "rx multi NIC", rebaselined.Network.RXBytesPerSecond, 100)
	requireFloatPointer(t, "tx multi NIC", rebaselined.Network.TXBytesPerSecond, 10)
}

func TestSnapshotReaderNetworkUnavailableAndRecovery(t *testing.T) {
	host := newFakeHost()
	host.dirError = errors.New("sysfs unavailable")
	reader := newSnapshotReader(host.ops())
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	offline, _ := reader.snapshot(now)
	if offline.Network.State != StateUnavailable || offline.Network.RXBytesPerSecond != nil || offline.Network.TXBytesPerSecond != nil || offline.Network.SampledAt != nil {
		t.Fatalf("unavailable network should be empty: %+v", offline.Network)
	}

	host.dirError = nil
	now = now.Add(time.Second)
	baseline, _ := reader.snapshot(now)
	if baseline.Network.State != StateSampling || baseline.Network.SampledAt == nil {
		t.Fatalf("network should restart with a fresh sampling baseline: %+v", baseline.Network)
	}
	now = now.Add(5 * time.Second)
	host.setInterface("eth0", 1, "up", 1_050_000, 500_000, true)
	online, _ := reader.snapshot(now)
	if online.Network.State != StateOK {
		t.Fatalf("network did not recover: %+v", online.Network)
	}
	requireFloatPointer(t, "recovered rx", online.Network.RXBytesPerSecond, 10_000)
	requireFloatPointer(t, "recovered tx", online.Network.TXBytesPerSecond, 0)
}

func TestSnapshotReaderDegradesPerMetricWhenPlatformSourcesFail(t *testing.T) {
	host := newFakeHost()
	host.infoErr = errors.New("sysinfo blocked")
	host.statsErr = errors.New("statfs blocked")
	host.dirError = errors.New("sysfs blocked")
	for _, path := range []string{
		procStatPath, procMeminfoPath, procSelfCgroupPath, cgroupCPUStatPath,
		cgroupMemoryCurrentPath, cgroupMemoryStatPath,
	} {
		host.fileErrors[path] = errors.New("blocked")
	}
	reader := newSnapshotReader(host.ops())
	snapshot, err := reader.snapshot(time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("degraded snapshot must not fail the endpoint: %v", err)
	}
	if snapshot.CPU.State != StateUnavailable || snapshot.CPU.Percent != nil || snapshot.CPU.Cores != 2 ||
		snapshot.CPU.Load1 != nil || snapshot.CPU.Load5 != nil || snapshot.CPU.Load15 != nil {
		t.Fatalf("CPU did not degrade cleanly: %+v", snapshot.CPU)
	}
	if snapshot.Memory.State != StateUnavailable || snapshot.Memory.Percent != nil || snapshot.Memory.Swap.State != SwapUnavailable {
		t.Fatalf("memory did not degrade cleanly: %+v", snapshot.Memory)
	}
	if len(snapshot.Disks) != 1 || snapshot.Disks[0].Mount != "/" || snapshot.Disks[0].State != StateUnavailable || snapshot.Disks[0].Percent != nil {
		t.Fatalf("root disk did not degrade to one unavailable entry: %+v", snapshot.Disks)
	}
	if snapshot.Network.State != StateUnavailable || snapshot.Network.RXBytesPerSecond != nil || snapshot.Network.SampledAt != nil {
		t.Fatalf("network did not degrade cleanly: %+v", snapshot.Network)
	}
	if snapshot.System.State != StateUnavailable || snapshot.System.Architecture != "amd64" || snapshot.System.UptimeSeconds != nil {
		t.Fatalf("system did not degrade cleanly: %+v", snapshot.System)
	}
	if snapshot.PublicIP.State != PublicIPDisabled || snapshot.PublicIP.Address != nil {
		t.Fatalf("public IP placeholder changed on failure: %+v", snapshot.PublicIP)
	}
}

func TestSnapshotReaderHandlesMalformedProcFilesByFallingBack(t *testing.T) {
	host := newFakeHost()
	host.files[procStatPath] = "not a cpu line\n"
	host.files[procMeminfoPath] = "MemTotal: nope\n"
	reader := newSnapshotReader(host.ops())
	now := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
	first, _ := reader.snapshot(now)
	if first.CPU.State != StateSampling {
		t.Fatalf("malformed /proc/stat should fall back to cgroup sampling: %+v", first.CPU)
	}
	if first.Memory.Percent == nil || first.Memory.State != StateWarning {
		t.Fatalf("malformed meminfo should fall back to sysinfo/cgroup: %+v", first.Memory)
	}
	requireFloatPointer(t, "fallback memory percent", first.Memory.Percent, 350_000_000/float64(1<<30)*100)
	now = now.Add(time.Second)
	host.files[cgroupCPUStatPath] = "usage_usec 11500000\n"
	second, _ := reader.snapshot(now)
	// 1.5s of CPU in a 2s two-core window = 75%.
	requireFloatPointer(t, "cgroup fallback CPU percent", second.CPU.Percent, 75)
}

func TestSnapshotReaderSwapPresentAndExtremeDiskValues(t *testing.T) {
	host := newFakeHost()
	host.info.TotalSwap = 2 << 30
	host.info.FreeSwap = 1 << 30
	host.stats = platformStatfs{Bsize: math.MaxInt64, Blocks: math.MaxUint64, Bavail: math.MaxUint64}
	reader := newSnapshotReader(host.ops())
	snapshot, err := reader.snapshot(time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Memory.Swap.State != SwapOK || snapshot.Memory.Swap.TotalBytes != 2<<30 || snapshot.Memory.Swap.UsedBytes != 1<<30 || snapshot.Memory.Swap.Percent != 50 {
		t.Fatalf("Swap from sysinfo unexpected: %+v", snapshot.Memory.Swap)
	}
	if len(snapshot.Disks) != 1 || snapshot.Disks[0].Percent == nil {
		t.Fatalf("extreme disk stats should still yield a bounded entry: %+v", snapshot.Disks)
	}
	if got := *snapshot.Disks[0].Percent; math.IsNaN(got) || got < 0 || got > 100 {
		t.Fatalf("extreme disk percent out of bounds: %v", got)
	}
}

func TestSnapshotReaderArchitectureAndCoreFallbacks(t *testing.T) {
	host := newFakeHost()
	host.arch = ""
	host.cores = -1
	host.netNames = nil
	reader := newSnapshotReader(host.ops())
	snapshot, _ := reader.snapshot(time.Time{})
	if snapshot.System.Architecture != "unknown" || snapshot.CPU.Cores != 0 {
		t.Fatalf("architecture/core fallbacks unexpected: %+v %+v", snapshot.System, snapshot.CPU)
	}
	if snapshot.Network.State != StateUnavailable {
		t.Fatalf("empty sysfs net directory should be unavailable: %+v", snapshot.Network)
	}
}
