package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseXrayMembers() []testArchiveMember {
	return []testArchiveMember{
		{"xray", 0o755, []byte("official-shaped xray binary\n")},
		{"geoip.dat", 0o644, []byte("geoip fixture\n")},
		{"geosite.dat", 0o644, []byte("geosite fixture\n")},
		{"LICENSE", 0o644, []byte("MPL-2.0 fixture text\n")},
		{"README.md", 0o644, []byte("ignored readme fixture\n")},
	}
}

func baseCaddyMembers() []testArchiveMember {
	return []testArchiveMember{
		{"LICENSE", 0o644, []byte("Apache-2.0 fixture text\n")},
		{"README.md", 0o644, []byte("ignored caddy readme\n")},
		{"caddy", 0o755, []byte("official-shaped caddy binary\n")},
	}
}

func writeZipFixture(t *testing.T, path string, members []testArchiveMember) {
	t.Helper()
	h := &fakeHost{}
	h.writeTestZip(t, path, members)
}

func writeTarFixture(t *testing.T, path string, members []testArchiveMember) {
	t.Helper()
	h := &fakeHost{}
	h.writeTestTarGz(t, path, members)
}

func TestExtractOfficialShapeArchivesExactBytesAndModes(t *testing.T) {
	temp := t.TempDir()
	zipPath := filepath.Join(temp, "xray.zip")
	writeZipFixture(t, zipPath, baseXrayMembers())
	xrayDir := filepath.Join(temp, "xray-out")
	xrayFiles, err := extractRuntimeArchive(archiveXray, zipPath, xrayDir)
	if err != nil {
		t.Fatalf("extract Xray zip: %v", err)
	}
	if len(xrayFiles) != 4 {
		t.Fatalf("saved Xray files = %d, want 4 (README must be ignored)", len(xrayFiles))
	}
	for _, member := range baseXrayMembers() {
		if member.name == "README.md" {
			if _, saved := xrayFiles["README.md"]; saved {
				t.Error("README.md must be allowed but not saved")
			}
			if _, err := os.Stat(filepath.Join(xrayDir, "README.md")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("ignored README exists on disk: %v", err)
			}
			continue
		}
		file, ok := xrayFiles[member.name]
		if !ok {
			t.Fatalf("missing extracted member %q", member.name)
		}
		if data, err := os.ReadFile(file.path); err != nil || !bytes.Equal(data, member.data) {
			t.Errorf("extracted %s changed bytes: data=%q err=%v", member.name, data, err)
		}
		wantMode := os.FileMode(0o600)
		if member.mode.Perm()&0o111 != 0 {
			wantMode = 0o700
		}
		if file.mode != wantMode {
			t.Errorf("staged %s mode=%04o, want %04o", member.name, file.mode, wantMode)
		}
		if size := int64(len(member.data)); file.size != size {
			t.Errorf("staged %s size=%d, want %d", member.name, file.size, size)
		}
	}

	tarPath := filepath.Join(temp, "caddy.tar.gz")
	writeTarFixture(t, tarPath, baseCaddyMembers())
	caddyDir := filepath.Join(temp, "caddy-out")
	caddyFiles, err := extractRuntimeArchive(archiveCaddy, tarPath, caddyDir)
	if err != nil {
		t.Fatalf("extract Caddy tar.gz: %v", err)
	}
	if len(caddyFiles) != 2 {
		t.Fatalf("saved Caddy files = %d, want 2 (README must be ignored)", len(caddyFiles))
	}
	for _, name := range []string{"caddy", "LICENSE"} {
		file, ok := caddyFiles[name]
		if !ok {
			t.Fatalf("missing extracted Caddy member %q", name)
		}
		want := []byte("official-shaped caddy binary\n")
		if name == "LICENSE" {
			want = []byte("Apache-2.0 fixture text\n")
		}
		if data, err := os.ReadFile(file.path); err != nil || !bytes.Equal(data, want) {
			t.Errorf("extracted Caddy %s changed: %q %v", name, data, err)
		}
	}
}

func TestZipRejectsMaliciousMembersBeforeWritingFinalFiles(t *testing.T) {
	replace := func(name, newName string, mode os.FileMode, data []byte) func([]testArchiveMember) []testArchiveMember {
		return func(in []testArchiveMember) []testArchiveMember {
			out := append([]testArchiveMember(nil), in...)
			for index := range out {
				if out[index].name == name {
					out[index] = testArchiveMember{newName, mode, data}
				}
			}
			return out
		}
	}
	remove := func(name string) func([]testArchiveMember) []testArchiveMember {
		return func(in []testArchiveMember) []testArchiveMember {
			var out []testArchiveMember
			for _, member := range in {
				if member.name != name {
					out = append(out, member)
				}
			}
			return out
		}
	}
	appendMember := func(member testArchiveMember) func([]testArchiveMember) []testArchiveMember {
		return func(in []testArchiveMember) []testArchiveMember {
			return append(append([]testArchiveMember(nil), in...), member)
		}
	}
	replaceWith := func(name string, member testArchiveMember) func([]testArchiveMember) []testArchiveMember {
		return func(in []testArchiveMember) []testArchiveMember {
			out := append([]testArchiveMember(nil), in...)
			for index := range out {
				if out[index].name == name {
					out[index] = member
				}
			}
			return out
		}
	}
	bomb := bytes.Repeat([]byte{'0'}, 2<<20)
	cases := []struct {
		name   string
		mutate func([]testArchiveMember) []testArchiveMember
		want   string
	}{
		{"path-traversal", replace("geoip.dat", "../geoip.dat", 0o644, []byte("x")), "白名单"},
		{"absolute-path", replace("geoip.dat", "/geoip.dat", 0o644, []byte("x")), "白名单"},
		{"too-many-members", appendMember(testArchiveMember{"extra", 0o644, []byte("x")}), "过多成员"},
		{"unexpected-script", replaceWith("README.md", testArchiveMember{"install.sh", 0o755, []byte("#!/bin/sh\n")}), "白名单"},
		{"symlink", replace("geoip.dat", "geoip.dat", os.ModeSymlink|0o777, []byte("xray")), "不是普通文件"},
		{"duplicate", replaceWith("README.md", testArchiveMember{"LICENSE", 0o644, []byte("second license")}), "重复成员"},
		{"missing-required", remove("geoip.dat"), "缺少必需"},
		{"unexpected-executable-data", replace("geoip.dat", "geoip.dat", 0o755, []byte("data")), "意外的可执行"},
		{"binary-not-executable", replace("xray", "xray", 0o644, []byte("binary")), "未标记执行权限"},
		{"empty-member", replace("geoip.dat", "geoip.dat", 0o644, nil), "空文件"},
		{"compression-ratio-bomb", replace("geoip.dat", "geoip.dat", 0o644, bomb), "压缩比异常"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			path := filepath.Join(temp, "malicious.zip")
			writeZipFixture(t, path, tc.mutate(baseXrayMembers()))
			outDir := filepath.Join(temp, "private-out")
			_, err := extractRuntimeArchive(archiveXray, path, outDir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("extract error = %v, want %q", err, tc.want)
			}
			if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("private extraction directory was not removed after rejection: %v", statErr)
			}
		})
	}
}

func TestTarRejectsLinksSpecialFilesDuplicatesAndBombs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]testArchiveMember) []testArchiveMember
		want   string
	}{
		{"path-traversal", func(in []testArchiveMember) []testArchiveMember {
			in[2].name = "../caddy"
			return in
		}, "白名单"},
		{"absolute-path", func(in []testArchiveMember) []testArchiveMember {
			in[2].name = "/caddy"
			return in
		}, "白名单"},
		{"unexpected-script", func(in []testArchiveMember) []testArchiveMember {
			return append(in, testArchiveMember{"install.sh", 0o755, []byte("#!/bin/sh\n")})
		}, "白名单"},
		{"unexpected-executable-license", func(in []testArchiveMember) []testArchiveMember {
			in[0].mode = 0o755
			return in
		}, "意外的可执行"},
		{"binary-not-executable", func(in []testArchiveMember) []testArchiveMember {
			in[2].mode = 0o644
			return in
		}, "未标记执行权限"},
		{"duplicate", func(in []testArchiveMember) []testArchiveMember {
			return append(in, testArchiveMember{"LICENSE", 0o644, []byte("second license")})
		}, "重复成员"},
		{"missing-required", func(in []testArchiveMember) []testArchiveMember {
			return in[:2]
		}, "缺少必需"},
		{"empty-member", func(in []testArchiveMember) []testArchiveMember {
			in[0].data = nil
			return in
		}, "空文件"},
		{"compression-ratio-bomb", func(in []testArchiveMember) []testArchiveMember {
			in[2].data = bytes.Repeat([]byte{'0'}, 2<<20)
			return in
		}, "压缩比异常"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			path := filepath.Join(temp, "malicious.tar.gz")
			writeTarFixture(t, path, tc.mutate(baseCaddyMembers()))
			outDir := filepath.Join(temp, "private-out")
			_, err := extractRuntimeArchive(archiveCaddy, path, outDir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("extract error = %v, want %q", err, tc.want)
			}
			if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("private extraction directory was not removed after rejection: %v", statErr)
			}
		})
	}

	specialCases := []struct {
		name     string
		header   tar.Header
		expected string
	}{
		{"symlink", tar.Header{Name: "caddy", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh", Mode: 0o777}, "非普通文件"},
		{"hardlink", tar.Header{Name: "caddy", Typeflag: tar.TypeLink, Linkname: "LICENSE", Mode: 0o755}, "非普通文件"},
		{"directory", tar.Header{Name: "caddy", Typeflag: tar.TypeDir, Mode: 0o755}, "非普通文件"},
		{"char-device", tar.Header{Name: "caddy", Typeflag: tar.TypeChar, Mode: 0o755}, "非普通文件"},
		{"block-device", tar.Header{Name: "caddy", Typeflag: tar.TypeBlock, Mode: 0o755}, "非普通文件"},
		{"fifo", tar.Header{Name: "caddy", Typeflag: tar.TypeFifo, Mode: 0o755}, "非普通文件"},
		{"setuid", tar.Header{Name: "caddy", Typeflag: tar.TypeReg, Mode: 0o4755, Size: 1}, "特殊权限位"},
	}
	for _, tc := range specialCases {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			path := filepath.Join(temp, "special.tar.gz")
			file, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(file)
			tw := tar.NewWriter(gz)
			header := tc.header
			if header.Size > 0 {
				header.Size = int64(len([]byte("data")))
			}
			if err := tw.WriteHeader(&header); err != nil {
				t.Fatalf("write special header: %v", err)
			}
			if header.Size > 0 {
				if _, err := tw.Write([]byte("data")); err != nil {
					t.Fatalf("write special payload: %v", err)
				}
			}
			_ = tw.Close()
			_ = gz.Close()
			_ = file.Close()
			outDir := filepath.Join(temp, "private-out")
			_, err = extractRuntimeArchive(archiveCaddy, path, outDir)
			if err == nil || !strings.Contains(err.Error(), tc.expected) {
				t.Fatalf("extract error = %v, want %q", err, tc.expected)
			}
			if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("private extraction directory was not removed: %v", statErr)
			}
		})
	}
	t.Run("pax-extension", func(t *testing.T) {
		temp := t.TempDir()
		path := filepath.Join(temp, "pax.tar.gz")
		header := make([]byte, 512)
		copy(header[0:], "PaxHeaders.0/caddy")
		header[156] = 'x'
		raw := append(append([]byte(nil), header...), make([]byte, 1024)...)
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(file)
		if _, err := gz.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(temp, "private-out")
		_, err = extractRuntimeArchive(archiveCaddy, path, outDir)
		if err == nil || !strings.Contains(err.Error(), "非普通文件") {
			t.Fatalf("extract error = %v, want non-regular rejection", err)
		}
		if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("private extraction directory was not removed: %v", statErr)
		}
	})
}

func TestArchiveSizePolicyRejectsOversizedMembers(t *testing.T) {
	for _, tc := range []struct {
		kind archiveKind
		name string
		size uint64
		mode os.FileMode
	}{
		{archiveXray, "xray", 97 << 20, 0o755},
		{archiveXray, "geoip.dat", 33 << 20, 0o644},
		{archiveXray, "geosite.dat", 65 << 20, 0o644},
		{archiveXray, "LICENSE", 2 << 20, 0o644},
		{archiveCaddy, "caddy", 113 << 20, 0o755},
	} {
		pol := tc.kind.policies()[tc.name]
		err := checkMemberPolicy(tc.name, pol, tc.mode, tc.size, true)
		if err == nil || !strings.Contains(err.Error(), "异常过大") {
			t.Errorf("%s %s size=%d: error=%v, want oversized rejection", tc.kind, tc.name, tc.size, err)
		}
	}
}
