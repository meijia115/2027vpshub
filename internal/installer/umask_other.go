//go:build !unix

package installer

// HardenUmask is a no-op on development platforms. Target hosts are Linux,
// where every created directory and file is chmod'ed explicitly as well.
func HardenUmask() {}
