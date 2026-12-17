// Package sysinfo provides pure-Go host telemetry, boot-bound openip state,
// and SQLite-persisted monthly outbound traffic accounting.
package sysinfo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// OpenIPStatePath is stored in /run/vpshub so it is wiped on reboot and
	// survives panel service restarts within the same boot.
	OpenIPStatePath = "/run/vpshub/openip.json"
	bootIDPath      = "/proc/sys/kernel/random/boot_id"
	settingTraffic  = "traffic.config"
)

// HostInfo matches GET dashboard/overview -> host.
type HostInfo struct {
	IP        string `json:"ip"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	UptimeSec int64  `json:"uptime_sec"`
}

type LoadGauge struct {
	Pct   int     `json:"pct"`
	Avg1  float64 `json:"avg1"`
	Avg5  float64 `json:"avg5"`
	Avg15 float64 `json:"avg15"`
	Cores int     `json:"cores"`
}

type CPUGauge struct {
	Pct   int    `json:"pct"`
	Cores int    `json:"cores"`
	Model string `json:"model"`
}

type MemGauge struct {
	Pct        int     `json:"pct"`
	UsedMB     int64   `json:"used_mb"`
	TotalMB    int64   `json:"total_mb"`
	PanelRSSMB float64 `json:"panel_rss_mb"`
}

type SwapGauge struct {
	TotalMB int64 `json:"total_mb"`
	UsedMB  int64 `json:"used_mb"`
	UsedPct int   `json:"used_pct"`
}

type DiskGauge struct {
	Pct     int     `json:"pct"`
	UsedGB  float64 `json:"used_gb"`
	TotalGB float64 `json:"total_gb"`
	FreeGB  float64 `json:"free_gb"`
}

// Gauges matches GET dashboard/overview -> gauges.
type Gauges struct {
	Load LoadGauge `json:"load"`
	CPU  CPUGauge  `json:"cpu"`
	Mem  MemGauge  `json:"mem"`
	Swap SwapGauge `json:"swap"`
	Disk DiskGauge `json:"disk"`
}

// TrafficInfo matches GET dashboard/overview -> traffic.
type TrafficInfo struct {
	UsedBytes  int64  `json:"used_bytes"`
	LimitBytes int64  `json:"limit_bytes"`
	ResetDay   int    `json:"reset_day"`
	Mode       string `json:"mode"`
	RxBPS      int64  `json:"rx_bps"`
	TxBPS      int64  `json:"tx_bps"`
	NIC        string `json:"nic"`
}

// TrafficConfig is stored in settings under traffic.config.
type TrafficConfig struct {
	LimitBytes int64  `json:"limit_bytes"`
	ResetDay   int    `json:"reset_day"`
	Mode       string `json:"mode"`
	PrimaryNIC string `json:"primary_nic"`
}

// OpenIPState is written by vpshub ctl-rpc / vps_openip into /run/vpshub/openip.json.
type OpenIPState struct {
	BootID    string `json:"boot_id"`
	OpenedAt  int64  `json:"opened_at"`
	ExpiresAt int64  `json:"expires_at"`
	Minutes   int    `json:"minutes"`
}

// ReadBootID returns the Linux kernel boot UUID (or "non-linux" outside Linux).
func ReadBootID() string {
	raw, err := os.ReadFile(bootIDPath)
	if err != nil {
		return "non-linux"
	}
	return strings.TrimSpace(string(raw))
}

// ReadActiveOpenIP returns the active openip state only if boot_id matches and
// the expiration timestamp is still in the future.
func ReadActiveOpenIP(path string, now time.Time) (OpenIPState, bool) {
	if path == "" {
		path = OpenIPStatePath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return OpenIPState{}, false
	}
	var st OpenIPState
	if err := json.Unmarshal(raw, &st); err != nil {
		return OpenIPState{}, false
	}
	if st.BootID == "" || st.BootID != ReadBootID() {
		return OpenIPState{}, false
	}
	if now.Unix() >= st.ExpiresAt {
		return OpenIPState{}, false
	}
	return st, true
}

// WriteOpenIPState atomically writes openip.json bound to the current boot_id.
func WriteOpenIPState(path string, state OpenIPState) error {
	if path == "" {
		path = OpenIPStatePath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(path), 0o755)
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// RemoveOpenIPState removes openip.json when turning temporary access off.
func RemoveOpenIPState(path string) error {
	if path == "" {
		path = OpenIPStatePath
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Collector samples CPU, memory, swap, disk, load, and network counters and
// persists monthly outbound traffic deltas to SQLite.
type Collector struct {
	mu           sync.Mutex
	prevCPUTotal uint64
	prevCPUIdle  uint64
	prevNetAt    time.Time
	prevNIC      string
	prevRxBytes  uint64
	prevTxBytes  uint64
	cachedRxBPS  int64
	cachedTxBPS  int64
	cachedCPUPct int
	cachedPubIP  string
	pubIPChecked time.Time
}

// NewCollector creates a Collector seeded with an initial sample.
func NewCollector() *Collector {
	c := &Collector{}
	c.Sample()
	return c
}

// Sample updates CPU% and instantaneous network rates from /proc counters.
func (c *Collector) Sample() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if total, idle, ok := readProcStatCPU(); ok {
		if c.prevCPUTotal > 0 && total > c.prevCPUTotal {
			dt := total - c.prevCPUTotal
			di := idle - c.prevCPUIdle
			if dt > 0 && di <= dt {
				c.cachedCPUPct = int((dt - di) * 100 / dt)
			}
		}
		c.prevCPUTotal = total
		c.prevCPUIdle = idle
	}
	now := time.Now()
	if nic, rx, tx, ok := readPrimaryNetDev(""); ok {
		if !c.prevNetAt.IsZero() && c.prevNIC == nic && rx >= c.prevRxBytes && tx >= c.prevTxBytes {
			sec := now.Sub(c.prevNetAt).Seconds()
			if sec >= 0.2 {
				c.cachedRxBPS = int64(float64(rx-c.prevRxBytes) / sec)
				c.cachedTxBPS = int64(float64(tx-c.prevTxBytes) / sec)
			}
		}
		c.prevNetAt = now
		c.prevNIC = nic
		c.prevRxBytes = rx
		c.prevTxBytes = tx
	}
}

// Snapshot collects current HostInfo and Gauges without blocking on network I/O.
func (c *Collector) Snapshot(ctx context.Context) (HostInfo, Gauges) {
	c.Sample()
	c.mu.Lock()
	cpuPct := c.cachedCPUPct
	ip := c.cachedPubIP
	if ip == "" {
		ip = firstNonLoopbackIPv4()
	}
	c.mu.Unlock()

	hostname, _ := os.Hostname()
	host := HostInfo{
		IP:        ip,
		Hostname:  hostname,
		OS:        readOSPrettyName(),
		Arch:      runtime.GOARCH,
		UptimeSec: readUptimeSeconds(),
	}
	cores := runtime.NumCPU()
	if cores < 1 {
		cores = 1
	}
	a1, a5, a15 := readLoadAvg()
	loadPct := int((a1 / float64(cores)) * 100)
	if loadPct > 100 {
		loadPct = 100
	}
	if loadPct < 0 {
		loadPct = 0
	}
	memTotal, memUsed, swapTotal, swapUsed := readMemAndSwapMB()
	memPct := 0
	if memTotal > 0 {
		memPct = int(memUsed * 100 / memTotal)
	}
	swapPct := 0
	if swapTotal > 0 {
		swapPct = int(swapUsed * 100 / swapTotal)
	}
	diskTotal, diskUsed, diskFree, diskPct := readRootDiskGB()
	gauges := Gauges{
		Load: LoadGauge{Pct: loadPct, Avg1: a1, Avg5: a5, Avg15: a15, Cores: cores},
		CPU:  CPUGauge{Pct: cpuPct, Cores: cores, Model: readCPUModel()},
		Mem:  MemGauge{Pct: memPct, UsedMB: memUsed, TotalMB: memTotal, PanelRSSMB: readSelfRSSMB()},
		Swap: SwapGauge{TotalMB: swapTotal, UsedMB: swapUsed, UsedPct: swapPct},
		Disk: DiskGauge{Pct: diskPct, UsedGB: diskUsed, TotalGB: diskTotal, FreeGB: diskFree},
	}
	_ = ctx
	return host, gauges
}

// UpdateAndReadTraffic computes the delta since the last SQLite checkpoint and
// returns the current month's outbound total plus live rx/tx bytes per second.
func (c *Collector) UpdateAndReadTraffic(ctx context.Context, db *sql.DB, now time.Time) (TrafficInfo, error) {
	cfg := loadTrafficConfig(ctx, db)
	nic, rxTotal, txTotal, ok := readPrimaryNetDev(cfg.PrimaryNIC)
	if !ok {
		nic = cfg.PrimaryNIC
	}
	c.mu.Lock()
	rxBPS := c.cachedRxBPS
	txBPS := c.cachedTxBPS
	c.mu.Unlock()

	monthKey := currentCycleKey(now, cfg.ResetDay)
	var accRx, accTx, lastRx, lastTx int64
	var lastNIC string
	err := db.QueryRowContext(ctx,
		`SELECT rx_bytes, tx_bytes, last_nic, last_nic_rx, last_nic_tx FROM traffic_monthly WHERE month_key = ?`,
		monthKey).Scan(&accRx, &accTx, &lastNIC, &lastRx, &lastTx)
	if errors.Is(err, sql.ErrNoRows) {
		accRx, accTx = 0, 0
		lastNIC = nic
		lastRx = int64(rxTotal)
		lastTx = int64(txTotal)
		if _, insErr := db.ExecContext(ctx,
			`INSERT INTO traffic_monthly(month_key, rx_bytes, tx_bytes, last_nic, last_nic_rx, last_nic_tx, updated_at) VALUES (?, 0, 0, ?, ?, ?, ?)`,
			monthKey, lastNIC, lastRx, lastTx, now.Unix()); insErr != nil {
			return TrafficInfo{}, insErr
		}
	} else if err != nil {
		return TrafficInfo{}, err
	} else if ok && nic != "" {
		var deltaRx, deltaTx int64
		if lastNIC == nic {
			if int64(rxTotal) >= lastRx {
				deltaRx = int64(rxTotal) - lastRx
			} else {
				deltaRx = int64(rxTotal)
			}
			if int64(txTotal) >= lastTx {
				deltaTx = int64(txTotal) - lastTx
			} else {
				deltaTx = int64(txTotal)
			}
		}
		accRx += deltaRx
		accTx += deltaTx
		if _, updErr := db.ExecContext(ctx,
			`UPDATE traffic_monthly SET rx_bytes = ?, tx_bytes = ?, last_nic = ?, last_nic_rx = ?, last_nic_tx = ?, updated_at = ? WHERE month_key = ?`,
			accRx, accTx, nic, int64(rxTotal), int64(txTotal), now.Unix(), monthKey); updErr != nil {
			return TrafficInfo{}, updErr
		}
	}

	return TrafficInfo{
		UsedBytes:  accTx,
		LimitBytes: cfg.LimitBytes,
		ResetDay:   cfg.ResetDay,
		Mode:       cfg.Mode,
		RxBPS:      rxBPS,
		TxBPS:      txBPS,
		NIC:        nic,
	}, nil
}

func currentCycleKey(now time.Time, resetDay int) string {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	if now.Day() < resetDay {
		prev := now.AddDate(0, -1, 0)
		return prev.Format("2006-01")
	}
	return now.Format("2006-01")
}

func loadTrafficConfig(ctx context.Context, db *sql.DB) TrafficConfig {
	cfg := TrafficConfig{
		LimitBytes: 180 * 1024 * 1024 * 1024, // 180 GiB default display threshold
		ResetDay:   1,
		Mode:       "warn_only",
	}
	if db == nil {
		return cfg
	}
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingTraffic).Scan(&raw); err == nil && strings.TrimSpace(raw) != "" {
		var parsed TrafficConfig
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if parsed.LimitBytes > 0 {
				cfg.LimitBytes = parsed.LimitBytes
			}
			if parsed.ResetDay >= 1 && parsed.ResetDay <= 28 {
				cfg.ResetDay = parsed.ResetDay
			}
			if parsed.Mode != "" {
				cfg.Mode = parsed.Mode
			}
			cfg.PrimaryNIC = parsed.PrimaryNIC
		}
	}
	return cfg
}

func firstNonLoopbackIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return ""
}
