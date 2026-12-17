package sysinfo

import (
	"errors"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	procStatPath            = "/proc/stat"
	procMeminfoPath         = "/proc/meminfo"
	procSelfCgroupPath      = "/proc/self/cgroup"
	cgroupCPUStatPath       = "/sys/fs/cgroup/cpu.stat"
	cgroupMemoryCurrentPath = "/sys/fs/cgroup/memory.current"
	cgroupMemoryStatPath    = "/sys/fs/cgroup/memory.stat"
	sysClassNetPath         = "/sys/class/net"
	maxBaselineAge          = 30 * time.Second
)

var errUnsupportedPlatform = errors.New("host metrics are unsupported on this platform")

// platformSysinfo and platformStatfs are the small platform-specific pieces
// needed by the otherwise portable reader. Linux fills them from sysinfo(2) and
// statfs(2); tests provide deterministic in-memory implementations.
type platformSysinfo struct {
	Uptime    int64
	Loads     [3]uint64
	TotalRAM  uint64
	FreeRAM   uint64
	BufferRAM uint64
	TotalSwap uint64
	FreeSwap  uint64
	Unit      uint32
}

type platformStatfs struct {
	Bsize  int64
	Blocks uint64
	Bavail uint64
}

type platformOps struct {
	readFile func(string) ([]byte, error)
	readDir  func(string) ([]os.DirEntry, error)
	lstat    func(string) (os.FileInfo, error)
	sysinfo  func() (platformSysinfo, error)
	statfs   func(string) (platformStatfs, error)
	numCPU   func() int
	arch     string
}

type cpuSource string

const (
	cpuSourceProc   cpuSource = "proc_stat"
	cpuSourceCgroup cpuSource = "cgroup_v2_root"
)

type cpuBaseline struct {
	valid      bool
	source     cpuSource
	proc       cpuTimes
	cgroupUsec uint64
	at         time.Time
}

type interfaceCounters struct {
	rx uint64
	tx uint64
}

type networkBaseline struct {
	valid    bool
	at       time.Time
	counters map[string]interfaceCounters
}

// snapshotReader owns only short-lived delta baselines (CPU, network). It is
// serialized by Collector; it does not start goroutines or retain histories.
type snapshotReader struct {
	ops             platformOps
	cpuBaseline     cpuBaseline
	networkBaseline networkBaseline
}

func newSnapshotReader(ops platformOps) *snapshotReader {
	return &snapshotReader{ops: ops}
}

func (r *snapshotReader) snapshot(now time.Time) (Snapshot, error) {
	snapshot := Snapshot{
		CPU: CPUInfo{
			State: StateUnavailable,
			Cores: r.cpuCount(),
		},
		Memory: MemoryInfo{
			State: StateUnavailable,
			Swap:  SwapInfo{State: SwapUnavailable},
		},
		Disks: make([]DiskInfo, 0, 1),
		Network: NetworkInfo{
			State: StateUnavailable,
		},
		System: SystemInfo{
			State:        StateUnavailable,
			Architecture: r.architecture(),
		},
		// Deliberately disabled: this version never contacts a third party to
		// discover the server's public address.
		PublicIP: PublicIPInfo{State: PublicIPDisabled},
	}

	info, sysErr := r.readSysinfo()
	sysOK := sysErr == nil
	if sysOK {
		uptime := info.Uptime
		if uptime < 0 {
			uptime = 0
		}
		uptimeSeconds := uint64(uptime)
		snapshot.System.UptimeSeconds = &uptimeSeconds
		snapshot.System.State = StateOK
		snapshot.CPU.Load1 = floatPointer(float64(info.Loads[0]) / loadFixedPointScale)
		snapshot.CPU.Load5 = floatPointer(float64(info.Loads[1]) / loadFixedPointScale)
		snapshot.CPU.Load15 = floatPointer(float64(info.Loads[2]) / loadFixedPointScale)
	}
	snapshot.CPU.Percent, snapshot.CPU.State = r.sampleCPU(now)
	snapshot.Memory = r.sampleMemory(info, sysOK)
	snapshot.Disks = r.readDisks()
	snapshot.Network = r.sampleNetwork(now)
	return snapshot, nil
}

func (r *snapshotReader) readSysinfo() (platformSysinfo, error) {
	if r.ops.sysinfo == nil {
		return platformSysinfo{}, errUnsupportedPlatform
	}
	return r.ops.sysinfo()
}

func (r *snapshotReader) cpuCount() int {
	if r.ops.numCPU == nil {
		return 0
	}
	cores := r.ops.numCPU()
	if cores < 0 {
		return 0
	}
	return cores
}

func (r *snapshotReader) architecture() string {
	architecture := strings.TrimSpace(r.ops.arch)
	if architecture == "" {
		return "unknown"
	}
	return architecture
}

func (r *snapshotReader) readFile(path string) ([]byte, error) {
	if r.ops.readFile == nil {
		return nil, errUnsupportedPlatform
	}
	return r.ops.readFile(path)
}

func (r *snapshotReader) cgroupRootIsHostView() bool {
	data, err := r.readFile(procSelfCgroupPath)
	if err != nil {
		return false
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		fields := strings.SplitN(strings.TrimSpace(rawLine), ":", 3)
		if len(fields) == 3 && fields[0] == "0" && fields[1] == "" {
			path := strings.TrimSpace(fields[2])
			// ProtectControlGroups=true keeps the host cgroupns, so a systemd
			// service sees a non-root path such as /system.slice/vpshub.service.
			// A "/" path may be a private cgroup namespace; do not mistake its
			// root for the host and mislabel service-only usage as host-wide.
			return strings.HasPrefix(path, "/") && path != "/"
		}
	}
	return false
}

func (r *snapshotReader) setCPUBaseline(source cpuSource, proc cpuTimes, cgroupUsec uint64, at time.Time) {
	r.cpuBaseline = cpuBaseline{
		valid:      true,
		source:     source,
		proc:       proc,
		cgroupUsec: cgroupUsec,
		at:         at,
	}
}

func (r *snapshotReader) sampleCPU(now time.Time) (*float64, State) {
	var (
		source     cpuSource
		current    cpuTimes
		cgroupUsec uint64
	)
	if data, err := r.readFile(procStatPath); err == nil {
		if parsed, parseErr := parseProcStatCPU(data); parseErr == nil {
			source = cpuSourceProc
			current = parsed
		}
	}
	if source == "" && r.cgroupRootIsHostView() {
		if data, err := r.readFile(cgroupCPUStatPath); err == nil {
			if parsed, parseErr := parseCgroupCPUUsage(data); parseErr == nil {
				source = cpuSourceCgroup
				cgroupUsec = parsed
			}
		}
	}
	if source == "" {
		r.cpuBaseline = cpuBaseline{}
		return nil, StateUnavailable
	}

	previous := r.cpuBaseline
	if !previous.valid || previous.source != source || now.Before(previous.at) || now.Sub(previous.at) > maxBaselineAge {
		r.setCPUBaseline(source, current, cgroupUsec, now)
		return nil, StateSampling
	}

	var (
		percent float64
		ok      bool
	)
	if source == cpuSourceProc {
		percent, ok = cpuUsageFromProc(previous.proc, current)
	} else {
		percent, ok = cpuUsageFromCgroup(previous.cgroupUsec, cgroupUsec, now.Sub(previous.at), r.cpuCount())
	}
	// A reset/wrap or zero-delta sample becomes the next baseline. The next
	// poll then has a valid interval instead of reporting a negative or spike.
	r.setCPUBaseline(source, current, cgroupUsec, now)
	if !ok {
		return nil, StateSampling
	}
	percent = clampPercent(percent)
	return &percent, cpuStateForPercent(percent)
}

func (r *snapshotReader) cgroupRootWorkingSet() (uint64, bool) {
	if !r.cgroupRootIsHostView() {
		return 0, false
	}
	currentData, err := r.readFile(cgroupMemoryCurrentPath)
	if err != nil {
		return 0, false
	}
	current, err := parseSingleUint(currentData)
	if err != nil {
		return 0, false
	}
	statsData, err := r.readFile(cgroupMemoryStatPath)
	if err != nil {
		return 0, false
	}
	inactiveFile, ok := parseCgroupStatValue(statsData, "inactive_file")
	if !ok {
		return 0, false
	}
	if inactiveFile >= current {
		return 0, true
	}
	return current - inactiveFile, true
}

func scaledBytes(value uint64, unit uint32) uint64 {
	if unit == 0 {
		unit = 1
	}
	return saturatingMul(value, uint64(unit))
}

func (r *snapshotReader) sampleMemory(info platformSysinfo, sysOK bool) MemoryInfo {
	var (
		basics    memoryBasics
		memKnown  bool
		swapTotal uint64
		swapFree  uint64
		swapKnown bool
	)

	if data, err := r.readFile(procMeminfoPath); err == nil {
		if values, parseErr := parseMeminfo(data); parseErr == nil {
			if parsed, ok := memoryFromMeminfo(values); ok {
				basics = parsed
				memKnown = true
			}
			if total, ok := values["SwapTotal"]; ok {
				swapTotal = total
				swapFree = values["SwapFree"]
				swapKnown = true
			}
		}
	}

	if sysOK {
		total := scaledBytes(info.TotalRAM, info.Unit)
		if !memKnown && total > 0 {
			if workingSet, ok := r.cgroupRootWorkingSet(); ok {
				if workingSet > total {
					workingSet = total
				}
				basics = memoryBasics{totalBytes: total, availableBytes: total - workingSet}
				memKnown = true
			} else {
				// sysinfo(2) does not expose the page cache separately. This
				// fallback is conservative and is used only when neither
				// meminfo nor host-visible cgroup v2 accounting is readable.
				available := saturatingAdd(scaledBytes(info.FreeRAM, info.Unit), scaledBytes(info.BufferRAM, info.Unit))
				if available > total {
					available = total
				}
				basics = memoryBasics{totalBytes: total, availableBytes: available}
				memKnown = true
			}
		}
		if !swapKnown {
			swapTotal = scaledBytes(info.TotalSwap, info.Unit)
			swapFree = scaledBytes(info.FreeSwap, info.Unit)
			if swapFree > swapTotal {
				swapFree = swapTotal
			}
			swapKnown = true
		}
	}
	return buildMemory(memKnown, basics, swapKnown, swapTotal, swapFree)
}

func (r *snapshotReader) readDisks() []DiskInfo {
	// Additional disks can be appended here later; the API already returns a
	// list so the dashboard layout does not need a breaking change.
	mounts := []string{"/"}
	disks := make([]DiskInfo, 0, len(mounts))
	for _, mount := range mounts {
		if r.ops.statfs == nil {
			disks = append(disks, buildDisk(mount, false, 0, 0))
			continue
		}
		stats, err := r.ops.statfs(mount)
		if err != nil || stats.Bsize <= 0 {
			disks = append(disks, buildDisk(mount, false, 0, 0))
			continue
		}
		blockSize := uint64(stats.Bsize)
		total := saturatingMul(stats.Blocks, blockSize)
		available := saturatingMul(stats.Bavail, blockSize)
		if available > total {
			available = total
		}
		disks = append(disks, buildDisk(mount, total > 0, total, available))
	}
	return disks
}

type networkCandidate struct {
	name     string
	rx       uint64
	tx       uint64
	physical bool
}

func (r *snapshotReader) readNetwork() (map[string]interfaceCounters, error) {
	if r.ops.readDir == nil {
		return nil, errUnsupportedPlatform
	}
	entries, err := r.ops.readDir(sysClassNetPath)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var physical, virtual []networkCandidate
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		base := path.Join(sysClassNetPath, name)
		typeData, err := r.readFile(path.Join(base, "type"))
		if err != nil {
			continue
		}
		interfaceType, err := strconv.ParseUint(strings.TrimSpace(string(typeData)), 10, 64)
		// ARPHRD_ETHER (1) covers ordinary wired and wireless NICs. Tunnels and
		// loopback are not treated as physical uplinks.
		if err != nil || interfaceType != 1 {
			continue
		}
		stateData, err := r.readFile(path.Join(base, "operstate"))
		if err != nil {
			continue
		}
		operState := strings.ToLower(strings.TrimSpace(string(stateData)))
		if operState != "up" && operState != "unknown" {
			continue
		}
		rxData, rxErr := r.readFile(path.Join(base, "statistics", "rx_bytes"))
		txData, txErr := r.readFile(path.Join(base, "statistics", "tx_bytes"))
		if rxErr != nil || txErr != nil {
			continue
		}
		rx, rxParseErr := parseSingleUint(rxData)
		tx, txParseErr := parseSingleUint(txData)
		if rxParseErr != nil || txParseErr != nil {
			continue
		}
		physicalNIC := false
		if r.ops.lstat != nil {
			if _, err := r.ops.lstat(path.Join(base, "device")); err == nil {
				physicalNIC = true
			}
		}
		candidate := networkCandidate{name: name, rx: rx, tx: tx, physical: physicalNIC}
		if physicalNIC {
			physical = append(physical, candidate)
		} else {
			virtual = append(virtual, candidate)
		}
	}

	selected := physical
	if len(selected) == 0 && len(virtual) > 0 {
		// In a container there may be no physical NIC in sysfs. Use one busiest
		// virtual uplink rather than summing a bridge with all of its veths.
		best := virtual[0]
		for _, candidate := range virtual[1:] {
			if candidate.rx > best.rx || (candidate.rx == best.rx && candidate.tx > best.tx) {
				best = candidate
			}
		}
		selected = []networkCandidate{best}
	}
	if len(selected) == 0 {
		return nil, errors.New("no active ethernet interface found in sysfs")
	}
	counters := make(map[string]interfaceCounters, len(selected))
	for _, candidate := range selected {
		counters[candidate.name] = interfaceCounters{rx: candidate.rx, tx: candidate.tx}
	}
	return counters, nil
}

func sortedInterfaceNames(counters map[string]interfaceCounters) []string {
	names := make([]string, 0, len(counters))
	for name := range counters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sameInterfaceNames(names []string, counters map[string]interfaceCounters) bool {
	if len(names) != len(counters) {
		return false
	}
	for _, name := range names {
		if _, ok := counters[name]; !ok {
			return false
		}
	}
	return true
}

func (r *snapshotReader) storeNetworkBaseline(at time.Time, counters map[string]interfaceCounters) {
	copied := make(map[string]interfaceCounters, len(counters))
	for name, value := range counters {
		copied[name] = value
	}
	r.networkBaseline = networkBaseline{valid: true, at: at, counters: copied}
}

func (r *snapshotReader) sampleNetwork(now time.Time) NetworkInfo {
	current, err := r.readNetwork()
	if err != nil {
		r.networkBaseline = networkBaseline{}
		return NetworkInfo{State: StateUnavailable}
	}
	names := sortedInterfaceNames(current)
	sampledAt := now.UTC().Format(time.RFC3339)
	previous := r.networkBaseline
	if !previous.valid || now.Before(previous.at) || now.Sub(previous.at) > maxBaselineAge || !sameInterfaceNames(names, previous.counters) {
		r.storeNetworkBaseline(now, current)
		return NetworkInfo{State: StateSampling, SampledAt: &sampledAt}
	}

	var rxDelta, txDelta uint64
	for _, name := range names {
		value := current[name]
		old := previous.counters[name]
		if value.rx < old.rx || value.tx < old.tx {
			r.storeNetworkBaseline(now, current)
			return NetworkInfo{State: StateSampling, SampledAt: &sampledAt}
		}
		rxDelta = saturatingAdd(rxDelta, value.rx-old.rx)
		txDelta = saturatingAdd(txDelta, value.tx-old.tx)
	}
	elapsed := now.Sub(previous.at)
	r.storeNetworkBaseline(now, current)
	if elapsed <= 0 {
		return NetworkInfo{State: StateSampling, SampledAt: &sampledAt}
	}
	rxRate := float64(rxDelta) / elapsed.Seconds()
	txRate := float64(txDelta) / elapsed.Seconds()
	if math.IsInf(rxRate, 0) || math.IsNaN(rxRate) || math.IsInf(txRate, 0) || math.IsNaN(txRate) {
		return NetworkInfo{State: StateSampling, SampledAt: &sampledAt}
	}
	return NetworkInfo{
		State:            StateOK,
		RXBytesPerSecond: &rxRate,
		TXBytesPerSecond: &txRate,
		SampledAt:        &sampledAt,
	}
}

func floatPointer(value float64) *float64 {
	return &value
}
