//go:build linux

package sysinfo

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func newDefaultReader() *snapshotReader {
	return newSnapshotReader(platformOps{
		readFile: os.ReadFile,
		readDir:  os.ReadDir,
		lstat:    os.Lstat,
		sysinfo: func() (platformSysinfo, error) {
			var info unix.Sysinfo_t
			if err := unix.Sysinfo(&info); err != nil {
				return platformSysinfo{}, err
			}
			return platformSysinfo{
				Uptime:    info.Uptime,
				Loads:     info.Loads,
				TotalRAM:  info.Totalram,
				FreeRAM:   info.Freeram,
				BufferRAM: info.Bufferram,
				TotalSwap: info.Totalswap,
				FreeSwap:  info.Freeswap,
				Unit:      info.Unit,
			}, nil
		},
		statfs: func(path string) (platformStatfs, error) {
			var stats unix.Statfs_t
			if err := unix.Statfs(path, &stats); err != nil {
				return platformStatfs{}, err
			}
			return platformStatfs{Bsize: stats.Bsize, Blocks: stats.Blocks, Bavail: stats.Bavail}, nil
		},
		numCPU: runtime.NumCPU,
		arch:   runtime.GOARCH,
	})
}
