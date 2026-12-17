package installer

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxRuntimeArchiveBytes = int64(128 << 20)
	maxRuntimeExpanded     = uint64(128 << 20)
	maxCompressionRatio    = uint64(200)
	maxTarStreamOverhead   = uint64(1 << 20)
)

var upstreamVersionRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

type archiveKind int

const (
	archiveXray archiveKind = iota
	archiveCaddy
)

type memberPolicy struct {
	required   bool
	executable bool
	save       bool
	maxSize    int64
}

type archiveSpec struct {
	kind     archiveKind
	label    string
	source   string
	filename string
	version  string
	sha256   string
	size     int64
}

type stagedFile struct {
	path   string
	size   int64
	sha256 string
	mode   os.FileMode
}

func (k archiveKind) String() string {
	if k == archiveCaddy {
		return "caddy"
	}
	return "xray"
}

func (k archiveKind) label() string {
	if k == archiveCaddy {
		return "Caddy"
	}
	return "Xray"
}

func (k archiveKind) policies() map[string]memberPolicy {
	if k == archiveCaddy {
		return map[string]memberPolicy{
			"caddy":     {required: true, executable: true, save: true, maxSize: 112 << 20},
			"LICENSE":   {required: true, save: true, maxSize: 1 << 20},
			"README.md": {maxSize: 1 << 20},
		}
	}
	return map[string]memberPolicy{
		"xray":        {required: true, executable: true, save: true, maxSize: 96 << 20},
		"geoip.dat":   {required: true, save: true, maxSize: 32 << 20},
		"geosite.dat": {required: true, save: true, maxSize: 64 << 20},
		"LICENSE":     {required: true, save: true, maxSize: 1 << 20},
		"README.md":   {maxSize: 1 << 20},
	}
}

func newArchiveSpec(kind archiveKind, source, filename, version, digest, arch string, size int64) (archiveSpec, error) {
	spec := archiveSpec{kind: kind, label: kind.label(), source: source, filename: filename, version: version, size: size}
	if arch != "amd64" && arch != "arm64" {
		return spec, fmt.Errorf("不支持的 CPU 架构 %q", arch)
	}
	if !upstreamVersionRE.MatchString(version) {
		return spec, fmt.Errorf("%s 版本格式无效：%q", spec.label, version)
	}
	var expected string
	if kind == archiveCaddy {
		expected = fmt.Sprintf("caddy-%s-linux-%s.tar.gz", version, arch)
	} else {
		expected = fmt.Sprintf("xray-%s-linux-%s.zip", version, arch)
	}
	if filename != expected {
		return spec, fmt.Errorf("%s 归档文件名与受签版本/架构不符：期望 %s，实际 %q", spec.label, expected, filename)
	}
	spec.filename = expected
	spec.sha256 = strings.ToLower(strings.TrimSpace(digest))
	if len(spec.sha256) != 64 {
		return spec, fmt.Errorf("%s 归档 SHA-256 格式无效", spec.label)
	}
	if _, err := hex.DecodeString(spec.sha256); err != nil {
		return spec, fmt.Errorf("%s 归档 SHA-256 格式无效", spec.label)
	}
	if size <= 0 || size > maxRuntimeArchiveBytes {
		return spec, fmt.Errorf("%s 归档声明大小异常：%d 字节", spec.label, size)
	}
	if strings.TrimSpace(source) == "" {
		return spec, fmt.Errorf("缺少 %s 归档下载路径", spec.label)
	}
	return spec, nil
}

// stageArchiveCopy makes a private copy while hashing, then checks the exact
// name, size and digest from the signed manifest. All extraction consumes this
// copy, so replacing the original download afterwards cannot affect the bytes.
func stageArchiveCopy(spec archiveSpec, dest string) error {
	info, err := os.Lstat(spec.source)
	if err != nil {
		return fmt.Errorf("无法读取已下载的 %s 归档：%w", spec.label, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("已下载的 %s 归档不是普通文件，拒绝安装", spec.label)
	}
	if filepath.Base(spec.source) != spec.filename {
		return fmt.Errorf("%s 归档实际文件名与受签清单不符：期望 %s，实际 %s", spec.label, spec.filename, filepath.Base(spec.source))
	}
	if info.Size() != spec.size {
		return fmt.Errorf("%s 归档大小与受签清单不一致：期望 %d 字节，实际 %d 字节", spec.label, spec.size, info.Size())
	}
	source, err := os.Open(spec.source)
	if err != nil {
		return fmt.Errorf("无法打开已下载的 %s 归档：%w", spec.label, err)
	}
	defer source.Close()
	target, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("无法创建 %s 私有暂存副本：%w", spec.label, err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(target, hasher), io.LimitReader(source, spec.size+1))
	syncErr := target.Sync()
	closeErr := target.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("复制 %s 归档到私有暂存失败", spec.label)
	}
	if written != spec.size {
		_ = os.Remove(dest)
		return fmt.Errorf("%s 归档大小与受签清单不一致：期望 %d 字节，实际 %d 字节", spec.label, spec.size, written)
	}
	if hex.EncodeToString(hasher.Sum(nil)) != spec.sha256 {
		_ = os.Remove(dest)
		return fmt.Errorf("%s 归档 SHA-256 与受签清单不一致，拒绝安装", spec.label)
	}
	return nil
}

// extractRuntimeArchive extracts only fixed, regular official members into a
// new private directory. It never follows links, applies archive permissions
// as executable policy, or writes to the final installation paths.
func extractRuntimeArchive(kind archiveKind, archivePath, outDir string) (map[string]stagedFile, error) {
	if err := os.Mkdir(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 %s 私有解包目录失败：%w", kind.label(), err)
	}
	if err := os.Chmod(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("保护 %s 私有解包目录失败：%w", kind.label(), err)
	}
	var files map[string]stagedFile
	var err error
	if kind == archiveCaddy {
		files, err = extractTarGz(kind, archivePath, outDir)
	} else {
		files, err = extractZip(kind, archivePath, outDir)
	}
	if err != nil {
		_ = os.RemoveAll(outDir)
		return nil, err
	}
	return files, nil
}

func checkMemberPolicy(name string, pol memberPolicy, mode os.FileMode, size uint64, hasSizeLimit bool) error {
	if size == 0 {
		return fmt.Errorf("归档成员 %q 是空文件，拒绝解包", name)
	}
	if hasSizeLimit && (size > uint64(pol.maxSize) || size > maxRuntimeExpanded) {
		return fmt.Errorf("归档成员 %q 异常过大（%d 字节），拒绝解包", name, size)
	}
	if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("归档成员 %q 带有特殊权限位，拒绝解包", name)
	}
	if pol.executable && mode.Perm()&0o111 == 0 {
		return fmt.Errorf("官方可执行成员 %q 未标记执行权限，拒绝解包", name)
	}
	if !pol.executable && mode.Perm()&0o111 != 0 {
		return fmt.Errorf("归档成员 %q 是意外的可执行文件或脚本，拒绝解包", name)
	}
	return nil
}

func extractZip(kind archiveKind, archivePath, outDir string) (map[string]stagedFile, error) {
	policies := kind.policies()
	archive, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("打开 %s 私有归档副本失败：%w", kind.label(), err)
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取 %s 私有归档信息失败：%w", kind.label(), err)
	}
	reader, err := zip.NewReader(archive, info.Size())
	if err != nil {
		return nil, fmt.Errorf("%s zip 归档结构无效：%w", kind.label(), err)
	}
	if len(reader.File) > len(policies) {
		return nil, fmt.Errorf("%s zip 包含过多成员（%d 个），拒绝解包", kind.label(), len(reader.File))
	}
	seen := make(map[string]bool, len(reader.File))
	var total uint64
	staged := make(map[string]stagedFile)
	for _, member := range reader.File {
		name := member.Name
		pol, allowed := policies[name]
		if !allowed {
			return nil, fmt.Errorf("%s zip 包含不在固定白名单中的成员 %q，拒绝解包", kind.label(), name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s zip 包含重复成员 %q，拒绝解包", kind.label(), name)
		}
		seen[name] = true
		if member.Flags&0x1 != 0 {
			return nil, fmt.Errorf("%s zip 成员 %q 被加密，拒绝解包", kind.label(), name)
		}
		if member.Method != zip.Store && member.Method != zip.Deflate {
			return nil, fmt.Errorf("%s zip 成员 %q 使用了不支持的压缩方式，拒绝解包", kind.label(), name)
		}
		mode := member.Mode()
		if !mode.IsRegular() || member.FileInfo().IsDir() {
			return nil, fmt.Errorf("%s zip 成员 %q 不是普通文件（目录、链接或特殊文件一律拒绝）", kind.label(), name)
		}
		if err := checkMemberPolicy(name, pol, mode, member.UncompressedSize64, true); err != nil {
			return nil, err
		}
		if member.CompressedSize64 == 0 || member.UncompressedSize64 > maxCompressionRatio*member.CompressedSize64 {
			return nil, fmt.Errorf("%s zip 成员 %q 压缩比异常（疑似解压炸弹），拒绝解包", kind.label(), name)
		}
		if member.UncompressedSize64 > maxRuntimeExpanded-total {
			return nil, fmt.Errorf("%s zip 解压后总大小超过安全上限，拒绝解包", kind.label())
		}
		total += member.UncompressedSize64
		stream, err := member.Open()
		if err != nil {
			return nil, fmt.Errorf("打开 %s zip 成员 %q 失败：%w", kind.label(), name, err)
		}
		if !pol.save {
			if err := consumeIgnoredMember(stream, member.UncompressedSize64); err != nil {
				_ = stream.Close()
				return nil, fmt.Errorf("%s zip 成员 %q 校验失败：%w", kind.label(), name, err)
			}
			if err := stream.Close(); err != nil {
				return nil, fmt.Errorf("关闭 %s zip 成员 %q 失败：%w", kind.label(), name, err)
			}
			continue
		}
		file, err := writeStagedMember(stream, filepath.Join(outDir, name), member.UncompressedSize64, pol.executable)
		closeErr := stream.Close()
		if err != nil {
			return nil, fmt.Errorf("%s zip 成员 %q 校验失败：%w", kind.label(), name, err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("关闭 %s zip 成员 %q 失败：%w", kind.label(), name, closeErr)
		}
		staged[name] = file
	}
	for name, pol := range policies {
		if pol.required && !seen[name] {
			return nil, fmt.Errorf("%s zip 缺少必需的官方成员 %q，拒绝解包", kind.label(), name)
		}
	}
	return staged, nil
}

func extractTarGz(kind archiveKind, archivePath, outDir string) (map[string]stagedFile, error) {
	if err := prescanTarGz(kind, archivePath); err != nil {
		return nil, err
	}
	policies := kind.policies()
	archive, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("打开 %s 私有归档副本失败：%w", kind.label(), err)
	}
	defer archive.Close()
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return nil, fmt.Errorf("%s tar.gz 压缩流无效：%w", kind.label(), err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	seen := make(map[string]bool)
	var total uint64
	staged := make(map[string]stagedFile)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s tar.gz 归档结构无效：%w", kind.label(), err)
		}
		name := header.Name
		pol, allowed := policies[name]
		if !allowed {
			return nil, fmt.Errorf("%s tar.gz 包含不在固定白名单中的成员 %q，拒绝解包", kind.label(), name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s tar.gz 包含重复成员 %q，拒绝解包", kind.label(), name)
		}
		seen[name] = true
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("%s tar.gz 成员 %q 不是普通文件（链接、硬链接、设备、目录或其他特殊文件一律拒绝）", kind.label(), name)
		}
		mode := os.FileMode(header.Mode & 0o7777)
		if header.Mode&0o7000 != 0 {
			mode |= os.ModeSetuid
		}
		if header.Size < 0 {
			return nil, fmt.Errorf("%s tar.gz 成员 %q 声明大小无效", kind.label(), name)
		}
		size := uint64(header.Size)
		if err := checkMemberPolicy(name, pol, mode, size, true); err != nil {
			return nil, err
		}
		if size > maxRuntimeExpanded-total {
			return nil, fmt.Errorf("%s tar.gz 解压后总大小超过安全上限，拒绝解包", kind.label())
		}
		total += size
		if !pol.save {
			if err := consumeIgnoredMember(reader, size); err != nil {
				return nil, fmt.Errorf("%s tar.gz 成员 %q 校验失败：%w", kind.label(), name, err)
			}
			continue
		}
		file, err := writeStagedMember(reader, filepath.Join(outDir, name), size, pol.executable)
		if err != nil {
			return nil, fmt.Errorf("%s tar.gz 成员 %q 校验失败：%w", kind.label(), name, err)
		}
		staged[name] = file
	}
	for name, pol := range policies {
		if pol.required && !seen[name] {
			return nil, fmt.Errorf("%s tar.gz 缺少必需的官方成员 %q，拒绝解包", kind.label(), name)
		}
	}
	return staged, nil
}

// prescanTarGz reads raw 512-byte headers under a hard decompressed-byte
// budget before archive/tar sees them. It rejects directories, links, devices,
// PAX/GNU extension headers, duplicate/unexpected names and bombs in the
// compressed padding before any member is written.
func prescanTarGz(kind archiveKind, archivePath string) error {
	archive, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("打开 %s 私有归档副本失败：%w", kind.label(), err)
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		return fmt.Errorf("读取 %s 私有归档信息失败：%w", kind.label(), err)
	}
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return fmt.Errorf("%s tar.gz 压缩流无效：%w", kind.label(), err)
	}
	defer gz.Close()
	streamLimit := int64(maxRuntimeExpanded + maxTarStreamOverhead)
	limited := &io.LimitedReader{R: gz, N: streamLimit + 1}
	policies := kind.policies()
	seen := make(map[string]bool)
	var total uint64
	header := make([]byte, 512)
	for {
		n, err := io.ReadFull(limited, header)
		if errors.Is(err, io.EOF) && n == 0 {
			break
		}
		if err != nil {
			if limited.N == 0 {
				return fmt.Errorf("%s tar.gz 解压流超过安全大小上限（疑似解压炸弹），拒绝解包", kind.label())
			}
			return fmt.Errorf("%s tar.gz 归档头截断或无效：%w", kind.label(), err)
		}
		if allZero(header) {
			// Drain the rest inside the same hard budget so hidden gzip bombs
			// after the end-of-archive marker are also rejected.
			if _, err := io.Copy(io.Discard, limited); err != nil {
				return fmt.Errorf("读取 %s tar.gz 尾部失败：%w", kind.label(), err)
			}
			break
		}
		if string(header[257:262]) == "ustar" && cString(header[345:500]) != "" {
			return fmt.Errorf("%s tar.gz 使用了非固定根成员路径，拒绝解包", kind.label())
		}
		name := cString(header[0:100])
		typeflag := header[156]
		if typeflag != '0' && typeflag != 0 {
			return fmt.Errorf("%s tar.gz 包含非普通文件成员 %q（类型 %q；链接、设备、目录、扩展头等一律拒绝）", kind.label(), name, typeflag)
		}
		pol, allowed := policies[name]
		if !allowed {
			return fmt.Errorf("%s tar.gz 包含不在固定白名单中的成员 %q，拒绝解包", kind.label(), name)
		}
		if seen[name] {
			return fmt.Errorf("%s tar.gz 包含重复成员 %q，拒绝解包", kind.label(), name)
		}
		seen[name] = true
		size, err := parseTarOctal(header[124:136])
		if err != nil {
			return fmt.Errorf("%s tar.gz 成员 %q 声明大小无效", kind.label(), name)
		}
		modeValue, err := parseTarOctal(header[100:108])
		if err != nil {
			return fmt.Errorf("%s tar.gz 成员 %q 权限字段无效", kind.label(), name)
		}
		if modeValue > 0o7777 {
			return fmt.Errorf("%s tar.gz 成员 %q 权限位异常，拒绝解包", kind.label(), name)
		}
		mode := os.FileMode(modeValue)
		if modeValue&0o7000 != 0 {
			mode |= os.ModeSetuid
		}
		if err := checkMemberPolicy(name, pol, mode, uint64(size), true); err != nil {
			return err
		}
		if uint64(size) > maxRuntimeExpanded-total {
			return fmt.Errorf("%s tar.gz 解压后总大小超过安全上限，拒绝解包", kind.label())
		}
		total += uint64(size)
		padded := (size + 511) &^ 511
		if _, err := io.CopyN(io.Discard, limited, padded); err != nil {
			if limited.N == 0 {
				return fmt.Errorf("%s tar.gz 解压流超过安全大小上限（疑似解压炸弹），拒绝解包", kind.label())
			}
			return fmt.Errorf("%s tar.gz 成员 %q 数据被截断：%w", kind.label(), name, err)
		}
	}
	if limited.N == 0 {
		return fmt.Errorf("%s tar.gz 解压流超过安全大小上限（疑似解压炸弹），拒绝解包", kind.label())
	}
	consumed := uint64(streamLimit + 1 - limited.N)
	if info.Size() <= 0 || consumed > uint64(info.Size())*maxCompressionRatio {
		return fmt.Errorf("%s tar.gz 压缩比异常（疑似解压炸弹），拒绝解包", kind.label())
	}
	for name, pol := range policies {
		if pol.required && !seen[name] {
			return fmt.Errorf("%s tar.gz 缺少必需的官方成员 %q，拒绝解包", kind.label(), name)
		}
	}
	return nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func cString(data []byte) string {
	if index := strings.IndexByte(string(data), 0); index >= 0 {
		return string(data[:index])
	}
	return string(data)
}

func parseTarOctal(field []byte) (int64, error) {
	text := strings.Trim(string(field), " \x00")
	if text == "" {
		return 0, errors.New("empty tar number")
	}
	for _, r := range text {
		if r < '0' || r > '7' {
			return 0, errors.New("tar number is not octal")
		}
	}
	value, err := strconv.ParseInt(text, 8, 64)
	if err != nil || value < 0 {
		return 0, errors.New("tar number is out of range")
	}
	return value, nil
}

func writeStagedMember(reader io.Reader, dest string, expected uint64, executable bool) (stagedFile, error) {
	file, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return stagedFile{}, fmt.Errorf("创建暂存成员失败：%w", err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(reader, int64(expected)+1))
	syncErr := file.Sync()
	closeErr := file.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(dest)
		return stagedFile{}, errors.New("写入或同步暂存成员失败")
	}
	if uint64(written) != expected {
		_ = os.Remove(dest)
		return stagedFile{}, fmt.Errorf("实际大小与声明不符（声明 %d，读取 %d）", expected, written)
	}
	var trailing [1]byte
	if n, err := reader.Read(trailing[:]); n != 0 || !errors.Is(err, io.EOF) {
		_ = os.Remove(dest)
		return stagedFile{}, errors.New("成员结束标记或校验和无效")
	}
	mode := os.FileMode(0o600)
	if executable {
		mode = 0o700
	}
	if err := os.Chmod(dest, mode); err != nil {
		_ = os.Remove(dest)
		return stagedFile{}, fmt.Errorf("设置暂存成员权限失败：%w", err)
	}
	return stagedFile{path: dest, size: int64(expected), sha256: hex.EncodeToString(hasher.Sum(nil)), mode: mode}, nil
}

func consumeIgnoredMember(reader io.Reader, expected uint64) error {
	written, err := io.Copy(io.Discard, io.LimitReader(reader, int64(expected)+1))
	if err != nil {
		return err
	}
	if uint64(written) != expected {
		return fmt.Errorf("实际大小与声明不符（声明 %d，读取 %d）", expected, written)
	}
	var trailing [1]byte
	if n, err := reader.Read(trailing[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("成员结束标记或校验和无效")
	}
	return nil
}
