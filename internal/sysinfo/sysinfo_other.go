//go:build !linux

package sysinfo

import "runtime"

func readOSPrettyName() string                                          { return runtime.GOOS }
func readUptimeSeconds() int64                                          { return 0 }
func readLoadAvg() (float64, float64, float64)                          { return 0, 0, 0 }
func readProcStatCPU() (uint64, uint64, bool)                           { return 0, 0, false }
func readCPUModel() string                                              { return "" }
func readMemAndSwapMB() (int64, int64, int64, int64)                    { return 0, 0, 0, 0 }
func readSelfRSSMB() float64                                            { return 0 }
func readRootDiskGB() (float64, float64, float64, int)                  { return 0, 0, 0, 0 }
func readPrimaryNetDev(preferred string) (string, uint64, uint64, bool) { return "", 0, 0, false }
