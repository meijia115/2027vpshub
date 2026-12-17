package sysinfo

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

const loadFixedPointScale = 65536.0

type cpuTimes struct {
	total uint64
	idle  uint64
}

type memoryBasics struct {
	totalBytes     uint64
	availableBytes uint64
}

func saturatingAdd(values ...uint64) uint64 {
	var sum uint64
	for _, value := range values {
		if math.MaxUint64-sum < value {
			return math.MaxUint64
		}
		sum += value
	}
	return sum
}

func saturatingMul(left, right uint64) uint64 {
	high, low := bits.Mul64(left, right)
	if high != 0 {
		return math.MaxUint64
	}
	return low
}

func clampPercent(value float64) float64 {
	if math.IsNaN(value) || value <= 0 {
		return 0
	}
	if value >= 100 {
		return 100
	}
	return value
}

func percentage(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	if part >= total {
		return 100
	}
	return clampPercent(float64(part) / float64(total) * 100)
}

// ratioGreater and ratioLess compare fractions exactly without overflowing
// when counters approach uint64's limit.
func ratioGreater(part, total, numerator, denominator uint64) bool {
	if total == 0 {
		return false
	}
	leftHi, leftLo := bits.Mul64(part, denominator)
	rightHi, rightLo := bits.Mul64(total, numerator)
	return leftHi > rightHi || (leftHi == rightHi && leftLo > rightLo)
}

func ratioLess(part, total, numerator, denominator uint64) bool {
	if total == 0 {
		return false
	}
	leftHi, leftLo := bits.Mul64(part, denominator)
	rightHi, rightLo := bits.Mul64(total, numerator)
	return leftHi < rightHi || (leftHi == rightHi && leftLo < rightLo)
}

func parseProcStatCPU(data []byte) (cpuTimes, error) {
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			return cpuTimes{}, errors.New("proc stat does not start with aggregate cpu")
		}
		if len(fields) < 5 {
			return cpuTimes{}, errors.New("proc stat aggregate cpu has too few counters")
		}
		values := make([]uint64, 8)
		limit := len(fields) - 1
		if limit > len(values) {
			limit = len(values)
		}
		for index := 0; index < limit; index++ {
			value, err := strconv.ParseUint(fields[index+1], 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("parse proc stat cpu counter %d: %w", index, err)
			}
			values[index] = value
		}
		var total uint64
		for _, value := range values {
			total = saturatingAdd(total, value)
		}
		idle := saturatingAdd(values[3], values[4])
		if idle > total {
			idle = total
		}
		return cpuTimes{total: total, idle: idle}, nil
	}
	return cpuTimes{}, errors.New("proc stat has no aggregate cpu line")
}

func parseCgroupCPUUsage(data []byte) (uint64, error) {
	for _, rawLine := range strings.Split(string(data), "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) == 2 && fields[0] == "usage_usec" {
			value, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse cgroup usage_usec: %w", err)
			}
			return value, nil
		}
	}
	return 0, errors.New("cgroup cpu.stat has no usage_usec")
}

func parseCgroupStatValue(data []byte, key string) (uint64, bool) {
	for _, rawLine := range strings.Split(string(data), "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) == 2 && fields[0] == key {
			value, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, false
			}
			return value, true
		}
	}
	return 0, false
}

func parseSingleUint(data []byte) (uint64, error) {
	fields := strings.Fields(string(data))
	if len(fields) != 1 {
		return 0, errors.New("expected one unsigned integer")
	}
	value, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse unsigned integer: %w", err)
	}
	return value, nil
}

func cpuUsageFromProc(previous, current cpuTimes) (float64, bool) {
	if current.total < previous.total || current.idle < previous.idle || current.total <= previous.total {
		return 0, false
	}
	totalDelta := current.total - previous.total
	idleDelta := current.idle - previous.idle
	if idleDelta > totalDelta {
		idleDelta = totalDelta
	}
	busyDelta := totalDelta - idleDelta
	return clampPercent(float64(busyDelta) / float64(totalDelta) * 100), true
}

func cpuUsageFromCgroup(previousUsec, currentUsec uint64, elapsed time.Duration, cores int) (float64, bool) {
	if currentUsec < previousUsec || elapsed <= 0 || cores <= 0 {
		return 0, false
	}
	capacityUsec := elapsed.Seconds() * float64(cores) * 1_000_000
	if capacityUsec <= 0 || math.IsInf(capacityUsec, 0) || math.IsNaN(capacityUsec) {
		return 0, false
	}
	usedUsec := float64(currentUsec - previousUsec)
	return clampPercent(usedUsec / capacityUsec * 100), true
}

func cpuStateForPercent(percent float64) State {
	if percent >= CPUWarningPercent {
		return StateWarning
	}
	return StateOK
}

func parseMeminfo(data []byte) (map[string]uint64, error) {
	values := make(map[string]uint64)
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, rawValue, found := strings.Cut(line, ":")
		if !found {
			return nil, errors.New("meminfo line has no colon")
		}
		fields := strings.Fields(rawValue)
		if len(fields) == 0 {
			return nil, fmt.Errorf("meminfo %s has no value", strings.TrimSpace(key))
		}
		value, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse meminfo %s: %w", strings.TrimSpace(key), err)
		}
		if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
			value = saturatingMul(value, 1024)
		}
		values[strings.TrimSpace(key)] = value
	}
	if len(values) == 0 {
		return nil, errors.New("meminfo is empty")
	}
	return values, nil
}

func memoryFromMeminfo(values map[string]uint64) (memoryBasics, bool) {
	total, ok := values["MemTotal"]
	if !ok || total == 0 {
		return memoryBasics{}, false
	}
	if available, ok := values["MemAvailable"]; ok {
		if available > total {
			available = total
		}
		return memoryBasics{totalBytes: total, availableBytes: available}, true
	}
	free, hasFree := values["MemFree"]
	if !hasFree {
		return memoryBasics{}, false
	}
	available := saturatingAdd(free, values["Buffers"], values["Cached"])
	if available > total {
		available = total
	}
	return memoryBasics{totalBytes: total, availableBytes: available}, true
}

func buildSwap(known bool, total, free uint64) SwapInfo {
	if !known {
		return SwapInfo{State: SwapUnavailable}
	}
	if total == 0 {
		return SwapInfo{State: SwapMissing}
	}
	if free > total {
		free = total
	}
	used := total - free
	return SwapInfo{
		State:      SwapOK,
		TotalBytes: total,
		UsedBytes:  used,
		Percent:    percentage(used, total),
	}
}

func buildMemory(known bool, basics memoryBasics, swapKnown bool, swapTotal, swapFree uint64) MemoryInfo {
	swap := buildSwap(swapKnown, swapTotal, swapFree)
	if !known || basics.totalBytes == 0 {
		return MemoryInfo{State: StateUnavailable, Swap: swap}
	}
	available := basics.availableBytes
	if available > basics.totalBytes {
		available = basics.totalBytes
	}
	used := basics.totalBytes - available
	percent := percentage(used, basics.totalBytes)
	highUsage := ratioGreater(used, basics.totalBytes, uint64(MemoryWarningPercent), 100)
	state := StateOK
	if highUsage || swap.State != SwapOK {
		state = StateWarning
	}
	return MemoryInfo{
		State:          state,
		TotalBytes:     basics.totalBytes,
		UsedBytes:      used,
		AvailableBytes: available,
		Percent:        &percent,
		HighUsage:      highUsage,
		Swap:           swap,
	}
}

func buildDisk(mount string, known bool, total, available uint64) DiskInfo {
	if !known || total == 0 {
		return DiskInfo{Mount: mount, State: StateUnavailable}
	}
	if available > total {
		available = total
	}
	used := total - available
	percent := percentage(used, total)
	state := StateOK
	if ratioLess(available, total, uint64(DiskDangerFreePercent), 100) {
		state = StateDanger
	} else if ratioLess(available, total, uint64(DiskWarningFreePercent), 100) {
		state = StateWarning
	}
	return DiskInfo{
		Mount:          mount,
		State:          state,
		TotalBytes:     total,
		UsedBytes:      used,
		AvailableBytes: available,
		Percent:        &percent,
	}
}
