//go:build linux

package sysinfo

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readOSPrettyName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			v = strings.Trim(v, `"`)
			if v != "" {
				return v
			}
		}
	}
	return "Linux"
}

func readUptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

func readLoadAvg() (float64, float64, float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	a1, _ := strconv.ParseFloat(fields[0], 64)
	a5, _ := strconv.ParseFloat(fields[1], 64)
	a15, _ := strconv.ParseFloat(fields[2], 64)
	return a1, a5, a15
}

func readProcStatCPU() (uint64, uint64, bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		var total, idle uint64
		for idx, f := range fields[1:] {
			val, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				continue
			}
			total += val
			if idx == 3 || idx == 4 { // idle + iowait
				idle += val
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}

func readCPUModel() string {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "model name") {
			if _, val, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

func readMemAndSwapMB() (memTotalMB, memUsedMB, swapTotalMB, swapUsedMB int64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, 0
	}
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB, swapTotalKB, swapFreeKB int64
	hasAvail := false
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
			hasAvail = true
		case "MemFree:":
			memFreeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		case "SwapTotal:":
			swapTotalKB = val
		case "SwapFree:":
			swapFreeKB = val
		}
	}
	if !hasAvail {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	memUsedKB := memTotalKB - memAvailKB
	if memUsedKB < 0 {
		memUsedKB = 0
	}
	swapUsedKB := swapTotalKB - swapFreeKB
	if swapUsedKB < 0 {
		swapUsedKB = 0
	}
	return memTotalKB / 1024, memUsedKB / 1024, swapTotalKB / 1024, swapUsedKB / 1024
}

func readSelfRSSMB() float64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return math.Round((kb/1024.0)*10) / 10
				}
			}
		}
	}
	return 0
}

func readRootDiskGB() (totalGB, usedGB, freeGB float64, pct int) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return 0, 0, 0, 0
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bavail * bsize
	used := uint64(0)
	if total > st.Bfree*bsize {
		used = total - st.Bfree*bsize
	}
	const gb = 1024.0 * 1024.0 * 1024.0
	totalGB = math.Round((float64(total)/gb)*10) / 10
	usedGB = math.Round((float64(used)/gb)*10) / 10
	freeGB = math.Round((float64(free)/gb)*10) / 10
	if total > 0 {
		pct = int((used * 100) / total)
	}
	return totalGB, usedGB, freeGB, pct
}

func readDefaultRouteNIC() string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

func readPrimaryNetDev(preferred string) (string, uint64, uint64, bool) {
	if preferred == "" {
		preferred = readDefaultRouteNIC()
	}
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return "", 0, 0, false
	}
	type entry struct {
		name string
		rx   uint64
		tx   uint64
	}
	var fallback *entry
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 10 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if name == preferred {
			return name, rx, tx, true
		}
		if fallback == nil {
			fallback = &entry{name: name, rx: rx, tx: tx}
		}
	}
	if fallback != nil {
		return fallback.name, fallback.rx, fallback.tx, true
	}
	return "", 0, 0, false
}
