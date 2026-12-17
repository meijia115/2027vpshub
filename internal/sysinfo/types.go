// Package sysinfo collects a small, read-only snapshot of host resources for
// the administrator dashboard. It never changes system state.
package sysinfo

const (
	// RefreshAfterSeconds is the dashboard's default polling interval.
	RefreshAfterSeconds = 5

	// CPUWarningPercent is the threshold at which the UI marks CPU as busy.
	CPUWarningPercent = 90.0
	// MemoryWarningPercent is the threshold at which the UI suggests Swap.
	MemoryWarningPercent = 85.0
	// DiskDangerFreePercent and DiskWarningFreePercent classify free space.
	DiskDangerFreePercent  = 10.0
	DiskWarningFreePercent = 20.0
)

// State describes whether a metric is usable and whether it needs attention.
type State string

const (
	StateOK          State = "ok"
	StateWarning     State = "warning"
	StateDanger      State = "danger"
	StateSampling    State = "sampling"
	StateUnavailable State = "unavailable"
)

// SwapState separately distinguishes a host with no Swap from unreadable data.
type SwapState string

const (
	SwapOK          SwapState = "ok"
	SwapMissing     SwapState = "missing"
	SwapUnavailable SwapState = "unavailable"
)

// PublicIPState is disabled by default so the panel makes no third-party call.
type PublicIPState string

const (
	PublicIPDisabled    PublicIPState = "disabled"
	PublicIPOK          PublicIPState = "ok"
	PublicIPUnavailable PublicIPState = "unavailable"
)

// Snapshot is the public, read-only dashboard contract. Optional values are
// pointers so a caller can distinguish "not sampled" from a real zero.
type Snapshot struct {
	GeneratedAt         string       `json:"generated_at"`
	RefreshAfterSeconds int          `json:"refresh_after_seconds"`
	CPU                 CPUInfo      `json:"cpu"`
	Memory              MemoryInfo   `json:"memory"`
	Disks               []DiskInfo   `json:"disks"`
	Network             NetworkInfo  `json:"network"`
	System              SystemInfo   `json:"system"`
	PublicIP            PublicIPInfo `json:"public_ip"`
}

// CPUInfo contains process-affinity cores, load averages, and sampled usage.
type CPUInfo struct {
	State   State    `json:"state"`
	Percent *float64 `json:"percent"`
	Cores   int      `json:"cores"`
	Load1   *float64 `json:"load_1"`
	Load5   *float64 `json:"load_5"`
	Load15  *float64 `json:"load_15"`
}

// MemoryInfo uses available memory (including reclaimable cache) for its used
// figure. State is warning when memory is high or Swap is missing/unavailable.
type MemoryInfo struct {
	State          State    `json:"state"`
	TotalBytes     uint64   `json:"total_bytes"`
	UsedBytes      uint64   `json:"used_bytes"`
	AvailableBytes uint64   `json:"available_bytes"`
	Percent        *float64 `json:"percent"`
	HighUsage      bool     `json:"high_usage"`
	Swap           SwapInfo `json:"swap"`
}

// SwapInfo reports Swap usage; Percent is zero when Swap is absent.
type SwapInfo struct {
	State      SwapState `json:"state"`
	TotalBytes uint64    `json:"total_bytes"`
	UsedBytes  uint64    `json:"used_bytes"`
	Percent    float64   `json:"percent"`
}

// DiskInfo describes one mounted filesystem. Disks is a slice so later
// versions can append site and backup disks without changing the page shape.
type DiskInfo struct {
	Mount          string   `json:"mount"`
	State          State    `json:"state"`
	TotalBytes     uint64   `json:"total_bytes"`
	UsedBytes      uint64   `json:"used_bytes"`
	AvailableBytes uint64   `json:"available_bytes"`
	Percent        *float64 `json:"percent"`
}

// NetworkInfo carries upload/download rates derived from two host counter
// samples. Rates are bytes per second averaged over SampledAt's previous sample.
type NetworkInfo struct {
	State            State    `json:"state"`
	RXBytesPerSecond *float64 `json:"rx_bytes_per_second"`
	TXBytesPerSecond *float64 `json:"tx_bytes_per_second"`
	SampledAt        *string  `json:"sampled_at"`
}

// SystemInfo exposes only architecture and uptime, not hostnames or paths.
type SystemInfo struct {
	State         State   `json:"state"`
	Architecture  string  `json:"architecture"`
	UptimeSeconds *uint64 `json:"uptime_seconds"`
}

// PublicIPInfo is a placeholder interface for an explicitly enabled future
// provider. The default collector never performs an external lookup.
type PublicIPInfo struct {
	State   PublicIPState `json:"state"`
	Address *string       `json:"address"`
}
