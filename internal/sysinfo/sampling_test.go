package sysinfo

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestSaturatingAndPercentageHelpers(t *testing.T) {
	if got := saturatingAdd(1, 2, 3); got != 6 {
		t.Fatalf("saturatingAdd = %d, want 6", got)
	}
	if got := saturatingAdd(math.MaxUint64, 1); got != math.MaxUint64 {
		t.Fatalf("saturatingAdd overflow = %d, want MaxUint64", got)
	}
	if got := saturatingMul(4096, 1024); got != 4<<20 {
		t.Fatalf("saturatingMul = %d", got)
	}
	if got := saturatingMul(math.MaxUint64, 2); got != math.MaxUint64 {
		t.Fatalf("saturatingMul overflow = %d, want MaxUint64", got)
	}
	if got := percentage(0, 0); got != 0 {
		t.Fatalf("percentage(0,0) = %v, want 0", got)
	}
	if got := percentage(3, 0); got != 0 {
		t.Fatalf("percentage(total=0) = %v, want 0", got)
	}
	if got := percentage(0, 100); got != 0 {
		t.Fatalf("percentage(zero) = %v, want 0", got)
	}
	if got := percentage(50, 100); got != 50 {
		t.Fatalf("percentage(half) = %v, want 50", got)
	}
	if got := percentage(100, 100); got != 100 {
		t.Fatalf("percentage(full) = %v, want 100", got)
	}
	if got := percentage(150, 100); got != 100 {
		t.Fatalf("percentage(over total) = %v, want 100", got)
	}
	for _, value := range []float64{-1, math.NaN(), math.Inf(-1)} {
		if got := clampPercent(value); got != 0 {
			t.Errorf("clampPercent(%v) = %v, want 0", value, got)
		}
	}
	for _, value := range []float64{100, math.Inf(1), 1e300} {
		if got := clampPercent(value); got != 100 {
			t.Errorf("clampPercent(%v) = %v, want 100", value, got)
		}
	}
}

func TestRatioComparisonsAreExactAtLargeValues(t *testing.T) {
	total := uint64(100_000_000_000_000_000) * 100
	used := total / 100 * 86 // products inside ratio helpers overflow uint64
	if !ratioGreater(used, total, 85, 100) {
		t.Fatal("86% of a huge total was not classified above 85%")
	}
	if ratioGreater(used, total, 86, 100) {
		t.Fatal("exact 86% was classified above 86%")
	}
	if !ratioLess(total/10-1, total, 10, 100) {
		t.Fatal("just under 10% was not classified below 10%")
	}
	if ratioLess(total/10, total, 10, 100) {
		t.Fatal("exact 10% was classified below 10%")
	}
	if ratioGreater(1, 0, 1, 100) || ratioLess(1, 0, 1, 100) {
		t.Fatal("ratios with a zero denominator must be false")
	}
}

func TestParseProcStatCPU(t *testing.T) {
	valid := "cpu  100 20 30 400 50 6 7 8 99 100\ncpu0 1 2 3 4\n"
	got, err := parseProcStatCPU([]byte("\n\n" + valid))
	if err != nil {
		t.Fatalf("parseProcStatCPU valid: %v", err)
	}
	if got.total != 621 || got.idle != 450 {
		t.Fatalf("parsed cpu times = %+v, want total=621 idle=450", got)
	}

	minimal, err := parseProcStatCPU([]byte("cpu 1 2 3 4\n"))
	if err != nil || minimal.total != 10 || minimal.idle != 4 {
		t.Fatalf("parse minimal cpu = %+v, err=%v", minimal, err)
	}

	hugeLine := "cpu " + strings.Repeat("18446744073709551615 ", 8)
	huge, err := parseProcStatCPU([]byte(hugeLine))
	if err != nil {
		t.Fatalf("parse uint64 max cpu: %v", err)
	}
	if huge.total != math.MaxUint64 || huge.idle != math.MaxUint64 {
		t.Fatalf("huge cpu did not saturate safely: %+v", huge)
	}

	for name, input := range map[string]string{
		"empty":        "",
		"wrong first":  "cpu0 1 2 3 4\ncpu 1 2 3 4\n",
		"too few":      "cpu 1 2 3\n",
		"not a number": "cpu 1 x 3 4\n",
		"overflow":     "cpu 18446744073709551616 0 0 0\n",
		"negative":     "cpu -1 0 0 0\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseProcStatCPU([]byte(input)); err == nil {
				t.Fatalf("parseProcStatCPU(%q) unexpectedly succeeded", input)
			}
		})
	}
}

func TestCPUUsageFromProc(t *testing.T) {
	cases := []struct {
		name     string
		previous cpuTimes
		current  cpuTimes
		want     float64
		wantOK   bool
	}{
		{name: "idle", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 200, idle: 140}, want: 0, wantOK: true},
		{name: "full", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 200, idle: 40}, want: 100, wantOK: true},
		{name: "half", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 200, idle: 90}, want: 50, wantOK: true},
		{name: "seventy five", previous: cpuTimes{total: 0, idle: 0}, current: cpuTimes{total: 100, idle: 25}, want: 75, wantOK: true},
		{name: "zero total delta", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 100, idle: 40}, wantOK: false},
		{name: "total decreased", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 90, idle: 45}, wantOK: false},
		{name: "idle decreased", previous: cpuTimes{total: 100, idle: 40}, current: cpuTimes{total: 110, idle: 39}, wantOK: false},
		{name: "idle delta clamped", previous: cpuTimes{total: 20, idle: 10}, current: cpuTimes{total: 25, idle: 30}, want: 0, wantOK: true},
		{name: "large delta", previous: cpuTimes{total: math.MaxUint64 - 100, idle: math.MaxUint64 - 100}, current: cpuTimes{total: math.MaxUint64, idle: math.MaxUint64 - 50}, want: 50, wantOK: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, ok := cpuUsageFromProc(testCase.previous, testCase.current)
			if ok != testCase.wantOK {
				t.Fatalf("ok = %v, want %v (got %v)", ok, testCase.wantOK, got)
			}
			if ok && math.Abs(got-testCase.want) > 1e-9 {
				t.Fatalf("percent = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestCgroupCPUUsageAndThresholds(t *testing.T) {
	if got, ok := cpuUsageFromCgroup(1_000_000, 1_500_000, time.Second, 1); !ok || got != 50 {
		t.Fatalf("single-core usage = %v, ok=%v, want 50", got, ok)
	}
	if got, ok := cpuUsageFromCgroup(1_000_000, 1_500_000, time.Second, 2); !ok || got != 25 {
		t.Fatalf("two-core usage = %v, ok=%v, want 25", got, ok)
	}
	if got, ok := cpuUsageFromCgroup(100, 100, time.Second, 1); !ok || got != 0 {
		t.Fatalf("idle cgroup usage = %v, ok=%v, want 0,true", got, ok)
	}
	if _, ok := cpuUsageFromCgroup(101, 100, time.Second, 1); ok {
		t.Fatal("decreased cgroup usage was not treated as a counter reset")
	}
	if _, ok := cpuUsageFromCgroup(100, 101, 0, 1); ok {
		t.Fatal("zero elapsed interval was accepted")
	}
	if _, ok := cpuUsageFromCgroup(100, 101, time.Second, 0); ok {
		t.Fatal("zero core count was accepted")
	}
	if got, ok := cpuUsageFromCgroup(0, 100_000_000, time.Second, 1); !ok || got != 100 {
		t.Fatalf("over-capacity usage = %v, ok=%v, want clamped 100", got, ok)
	}
	if got, ok := cpuUsageFromCgroup(0, math.MaxUint64, time.Second, 1); !ok || got != 100 {
		t.Fatalf("huge cgroup counter = %v, ok=%v, want clamped 100", got, ok)
	}

	for _, testCase := range []struct {
		percent float64
		want    State
	}{
		{-0.1, StateOK}, {0, StateOK}, {89.999, StateOK}, {90, StateWarning}, {100, StateWarning},
	} {
		if got := cpuStateForPercent(testCase.percent); got != testCase.want {
			t.Errorf("cpuStateForPercent(%v) = %q, want %q", testCase.percent, got, testCase.want)
		}
	}
}

func TestParseCgroupAndSingleUint(t *testing.T) {
	usage, err := parseCgroupCPUUsage([]byte("usage_usec 42\nuser_usec 20\nsystem_usec 22\n"))
	if err != nil || usage != 42 {
		t.Fatalf("parse cgroup usage = %d, err=%v", usage, err)
	}
	for _, invalid := range []string{"", "user_usec 10\n", "usage_usec -1\n", "usage_usec 1 extra\n"} {
		if _, err := parseCgroupCPUUsage([]byte(invalid)); err == nil {
			t.Errorf("invalid cgroup usage %q accepted", invalid)
		}
	}
	if value, ok := parseCgroupStatValue([]byte("anon 100\ninactive_file 25\n"), "inactive_file"); !ok || value != 25 {
		t.Fatalf("inactive_file = %d, ok=%v", value, ok)
	}
	if _, ok := parseCgroupStatValue([]byte("inactive_file nope\n"), "inactive_file"); ok {
		t.Fatal("invalid cgroup stat value was accepted")
	}
	if _, ok := parseCgroupStatValue([]byte("anon 100\n"), "inactive_file"); ok {
		t.Fatal("missing cgroup stat key was accepted")
	}
	if got, err := parseSingleUint([]byte(" 123\n")); err != nil || got != 123 {
		t.Fatalf("parseSingleUint = %d, err=%v", got, err)
	}
	for _, invalid := range []string{"", "1 2", "-1", "abc", "18446744073709551616"} {
		if _, err := parseSingleUint([]byte(invalid)); err == nil {
			t.Errorf("parseSingleUint(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestParseMeminfoAndMemoryFromMeminfo(t *testing.T) {
	values, err := parseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\nHugePages_Total: 2\n"))
	if err != nil {
		t.Fatalf("parseMeminfo: %v", err)
	}
	if values["MemTotal"] != 1000*1024 || values["HugePages_Total"] != 2 {
		t.Fatalf("parsed meminfo values unexpected: %+v", values)
	}
	basics, ok := memoryFromMeminfo(values)
	if !ok || basics.totalBytes != 1000*1024 || basics.availableBytes != 300*1024 {
		t.Fatalf("memoryFromMeminfo without MemAvailable = %+v, ok=%v", basics, ok)
	}

	withAvailable, err := parseMeminfo([]byte("MemTotal: 1000 kB\nMemAvailable: 800 kB\nMemFree: 1 kB\n"))
	if err != nil {
		t.Fatalf("parseMeminfo available: %v", err)
	}
	basics, ok = memoryFromMeminfo(withAvailable)
	if !ok || basics.availableBytes != 800*1024 {
		t.Fatalf("MemAvailable was not preferred: %+v, ok=%v", basics, ok)
	}
	withAvailable["MemAvailable"] = 5000 * 1024
	basics, ok = memoryFromMeminfo(withAvailable)
	if !ok || basics.availableBytes != basics.totalBytes {
		t.Fatalf("available bytes were not clamped: %+v, ok=%v", basics, ok)
	}
	if _, ok := memoryFromMeminfo(map[string]uint64{"MemTotal": 0, "MemAvailable": 0}); ok {
		t.Fatal("zero total memory was treated as known")
	}
	if _, ok := memoryFromMeminfo(map[string]uint64{"MemTotal": 100}); ok {
		t.Fatal("memory without available/free data was treated as known")
	}
	huge, err := parseMeminfo([]byte("MemTotal: 18446744073709551615 kB\n"))
	if err != nil || huge["MemTotal"] != math.MaxUint64 {
		t.Fatalf("huge meminfo did not saturate: %v err=%v", huge["MemTotal"], err)
	}
	for _, invalid := range []string{"", "MemTotal 100\n", "MemTotal:\n", "MemTotal: nope\n"} {
		if _, err := parseMeminfo([]byte(invalid)); err == nil {
			t.Errorf("parseMeminfo(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestBuildMemoryThresholdsAndSwapStates(t *testing.T) {
	gib := uint64(1 << 30)

	atThreshold := buildMemory(true, memoryBasics{totalBytes: 1000, availableBytes: 150}, true, 1000, 500)
	if atThreshold.State != StateOK || atThreshold.HighUsage || atThreshold.Percent == nil || *atThreshold.Percent != 85 {
		t.Fatalf("exactly 85%% should not warn: %+v", atThreshold)
	}
	if atThreshold.UsedBytes != 850 || atThreshold.AvailableBytes != 150 || atThreshold.Swap.Percent != 50 || atThreshold.Swap.State != SwapOK {
		t.Fatalf("unexpected memory/swap numbers: %+v", atThreshold)
	}

	aboveThreshold := buildMemory(true, memoryBasics{totalBytes: 1000, availableBytes: 149}, true, 1000, 500)
	if aboveThreshold.State != StateWarning || !aboveThreshold.HighUsage || *aboveThreshold.Percent != 85.1 {
		t.Fatalf(">85%% should warn: %+v", aboveThreshold)
	}
	if aboveThreshold.Swap.State != SwapOK {
		t.Fatal("a healthy Swap should remain ok when memory alone is high")
	}

	noSwap := buildMemory(true, memoryBasics{totalBytes: 1000, availableBytes: 900}, true, 0, 0)
	if noSwap.State != StateWarning || noSwap.HighUsage || noSwap.Swap.State != SwapMissing || noSwap.Swap.TotalBytes != 0 || noSwap.Swap.Percent != 0 {
		t.Fatalf("missing Swap should mark the card warning without false high usage: %+v", noSwap)
	}
	unknownSwap := buildMemory(true, memoryBasics{totalBytes: 1000, availableBytes: 900}, false, 0, 0)
	if unknownSwap.State != StateWarning || unknownSwap.Swap.State != SwapUnavailable {
		t.Fatalf("unknown Swap should be distinct from missing: %+v", unknownSwap)
	}
	unavailable := buildMemory(false, memoryBasics{}, true, 1000, 500)
	if unavailable.State != StateUnavailable || unavailable.Percent != nil || unavailable.Swap.State != SwapOK {
		t.Fatalf("unknown memory should keep percentage nil but swap if known: %+v", unavailable)
	}
	zeroTotal := buildMemory(true, memoryBasics{totalBytes: 0}, true, 0, 0)
	if zeroTotal.State != StateUnavailable || zeroTotal.Percent != nil {
		t.Fatalf("zero total memory must avoid division by zero: %+v", zeroTotal)
	}
	clamped := buildMemory(true, memoryBasics{totalBytes: 1000, availableBytes: 2000}, true, 1000, 2000)
	if clamped.UsedBytes != 0 || clamped.Percent == nil || *clamped.Percent != 0 || clamped.Swap.UsedBytes != 0 {
		t.Fatalf("over-total values were not clamped: %+v", clamped)
	}

	total := uint64(100_000_000_000_000_000) * 100
	big := buildMemory(true, memoryBasics{totalBytes: total, availableBytes: total / 10}, true, total, total)
	if big.State != StateWarning || !big.HighUsage || big.Percent == nil || *big.Percent <= 89.9 {
		t.Fatalf("large memory ratio was misclassified: %+v", big)
	}
	healthy := buildMemory(true, memoryBasics{totalBytes: gib, availableBytes: gib / 2}, true, gib, gib/2)
	if healthy.State != StateOK || healthy.HighUsage {
		t.Fatalf("healthy memory unexpectedly warned: %+v", healthy)
	}
}

func TestBuildDiskThresholdsAndBoundaries(t *testing.T) {
	unavailable := buildDisk("/", false, 1024, 512)
	if unavailable.State != StateUnavailable || unavailable.Percent != nil {
		t.Fatalf("unknown disk should be unavailable without percent: %+v", unavailable)
	}
	zeroTotal := buildDisk("/", true, 0, 0)
	if zeroTotal.State != StateUnavailable || zeroTotal.Percent != nil {
		t.Fatalf("zero-total disk divided by zero: %+v", zeroTotal)
	}
	empty := buildDisk("/", true, 1000, 1000)
	if empty.State != StateOK || empty.UsedBytes != 0 || empty.Percent == nil || *empty.Percent != 0 {
		t.Fatalf("empty disk should be 0%% used and healthy: %+v", empty)
	}
	cases := []struct {
		name        string
		total       uint64
		available   uint64
		wantState   State
		wantPercent float64
	}{
		{name: "healthy", total: 1000, available: 500, wantState: StateOK, wantPercent: 50},
		{name: "exact 20% free", total: 1000, available: 200, wantState: StateOK, wantPercent: 80},
		{name: "just below 20% free", total: 10000, available: 1999, wantState: StateWarning, wantPercent: 80.01},
		{name: "exact 10% free is warning", total: 1000, available: 100, wantState: StateWarning, wantPercent: 90},
		{name: "just below 10% free", total: 10000, available: 999, wantState: StateDanger, wantPercent: 90.01},
		{name: "full", total: 1000, available: 0, wantState: StateDanger, wantPercent: 100},
		{name: "available above total", total: 1000, available: 2000, wantState: StateOK, wantPercent: 0},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := buildDisk("/", true, testCase.total, testCase.available)
			if got.State != testCase.wantState || got.Percent == nil || math.Abs(*got.Percent-testCase.wantPercent) > 1e-9 {
				t.Fatalf("disk = %+v, want state=%q percent=%v", got, testCase.wantState, testCase.wantPercent)
			}
			if got.UsedBytes+got.AvailableBytes != got.TotalBytes {
				t.Fatalf("disk accounting does not add up: %+v", got)
			}
		})
	}
	total := uint64(1) << 63
	large := buildDisk("/", true, total, total/10-1)
	if large.State != StateDanger || large.Percent == nil || *large.Percent < 90 {
		t.Fatalf("large disk ratio was misclassified: %+v", large)
	}
}
