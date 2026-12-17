//go:build !linux

package sysinfo

import "runtime"

func newDefaultReader() *snapshotReader {
	return newSnapshotReader(platformOps{
		numCPU: runtime.NumCPU,
		arch:   runtime.GOARCH,
	})
}
