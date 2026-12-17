#!/usr/bin/env bash
# Review-CI only: install into an ephemeral Ubuntu 24.04 GitHub-hosted runner.
# Uses an ephemeral test signing key and a loopback HTTPS mirror; never reads
# production secrets, never publishes, and never touches Alwaysdata.
set -Eeuo pipefail
umask 077

VERSION="${VPSHUB_E2E_VERSION:-0.5.0-m5.ci}"
TMP="$(mktemp -d)"
SERVER_PID=''

cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    rm -rf -- "${TMP}"
}
trap cleanup EXIT
on_error() {
    local rc="$1" line="$2"
    printf '::error title=M3 Ubuntu E2E shell error::command exited %s at script line %s (see job log for the command and output).\n' "${rc}" "${line}" >&2
}
trap 'on_error "$?" "$LINENO"' ERR

step() {
    printf '== %s ==\n' "$*"
}

fail() {
    printf 'M3_LINUX_E2E_FAILED: %s\n' "$*" >&2
    printf '::error title=M3 Ubuntu E2E failed::%s\n' "$*" >&2
    exit 1
}

for tool in sudo go python3 node openssl curl base64 sha256sum systemctl systemd-analyze; do
    command -v "${tool}" >/dev/null 2>&1 || fail "missing CI test tool: ${tool}"
done
sudo -n true || fail "this review-only E2E job requires passwordless sudo"
[[ -f web/dist/index.html ]] || fail "web/dist is missing; download the built frontend artifact first"
[[ "$(id -u)" != 0 ]] || fail "expected the GitHub runner user, not root, before testing sudo"

read -r SERVER_PORT PANEL_PORT < <(python3 - <<'PY'
import socket
ports = []
for _ in range(2):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    s.close()
print(*ports)
PY
)
[[ "${SERVER_PORT}" =~ ^[0-9]+$ && "${PANEL_PORT}" =~ ^[0-9]+$ ]] || fail "could not reserve loopback test ports"
step "build real static amd64 panel and installer with the built frontend"
mkdir -p "${TMP}/dist"
built_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ldflags="-s -w -X github.com/meijia115/2027vpshub/internal/buildinfo.Version=${VERSION} -X github.com/meijia115/2027vpshub/internal/buildinfo.Commit=${GITHUB_SHA:-local} -X github.com/meijia115/2027vpshub/internal/buildinfo.BuiltAt=${built_at}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="${ldflags}" \
    -o "${TMP}/dist/vpshub-${VERSION}-linux-amd64" ./cmd/vpshub
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="${ldflags}" \
    -o "${TMP}/dist/vpshub-installer-${VERSION}-linux-amd64" ./cmd/vpshub-installer
file "${TMP}/dist/vpshub-${VERSION}-linux-amd64" | grep -q 'statically linked' || fail "panel binary is not static"
file "${TMP}/dist/vpshub-installer-${VERSION}-linux-amd64" | grep -q 'statically linked' || fail "installer binary is not static"
# This review job executes the native amd64 assets. Non-empty arm64 copies let
# the same release-plan contract be exercised without claiming arm64 execution.
cp "${TMP}/dist/vpshub-${VERSION}-linux-amd64" "${TMP}/dist/vpshub-${VERSION}-linux-arm64"
cp "${TMP}/dist/vpshub-installer-${VERSION}-linux-amd64" "${TMP}/dist/vpshub-installer-${VERSION}-linux-arm64"

step "download official runtime archives named by the verified public primary manifest"
PUBLIC_PRIMARY="${VPSHUB_E2E_PUBLIC_PRIMARY:-https://guitu.alwaysdata.net}"
mkdir -p "${TMP}/public"
for name in deps-manifest.json deps-manifest.sig; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 \
        --output "${TMP}/public/${name}" "${PUBLIC_PRIMARY}/${name}" \
        || fail "could not download verified primary ${name}"
done
node scripts/verify_manifest.mjs "${TMP}/public/deps-manifest.json" "${TMP}/public/deps-manifest.sig" \
    || fail "the public primary manifest did not pass the pinned Ed25519 signature verification"
python3 - "${TMP}/public/deps-manifest.json" >"${TMP}/runtime-assets.tsv" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
for slug in ("xray", "caddy"):
    package = next((item for item in manifest["packages"] if item["slug"] == slug), None)
    if package is None:
        raise SystemExit(f"signed primary manifest is missing {slug}")
    for arch in ("amd64", "arm64"):
        asset = package["assets"][arch]
        print("\t".join([slug, arch, package["version"], asset["filename"], asset["sha256"], str(asset["size"])]))
PY
XRAY_VERSION="$(awk -F '\t' '$1 == "xray" {print $3; exit}' "${TMP}/runtime-assets.tsv")"
CADDY_VERSION="$(awk -F '\t' '$1 == "caddy" {print $3; exit}' "${TMP}/runtime-assets.tsv")"
[[ -n "${XRAY_VERSION}" && -n "${CADDY_VERSION}" ]] || fail "could not resolve signed Xray/Caddy versions"
while IFS=$'\t' read -r slug arch runtime_version filename expected_sha expected_size; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 600 --retry 3 --retry-delay 2 \
        --output "${TMP}/dist/${filename}" "${PUBLIC_PRIMARY}/${filename}" \
        || fail "could not download official ${slug} ${arch} archive ${filename}"
    actual_sha="$(sha256sum "${TMP}/dist/${filename}" | awk '{print $1}')"
    actual_size="$(wc -c < "${TMP}/dist/${filename}" | tr -d '[:space:]')"
    [[ "${actual_sha}" == "${expected_sha}" && "${actual_size}" == "${expected_size}" ]] \
        || fail "official ${filename} does not match the signed primary size/SHA-256"
done < "${TMP}/runtime-assets.tsv"
echo "M5_REAL_OFFICIAL_ARCHIVES= xray_${XRAY_VERSION} caddy_${CADDY_VERSION}"

step "create ephemeral test signing key, signed manifest and rendered bootstrap"
openssl genpkey -algorithm ED25519 -out "${TMP}/test-signing-key.pem" >/dev/null 2>&1
openssl pkey -in "${TMP}/test-signing-key.pem" -pubout -out "${TMP}/test-public-key.pem" >/dev/null 2>&1
python3 scripts/render_install_bootstrap.py --dist "${TMP}/dist" --version "${VERSION}" \
    --xray-version "${XRAY_VERSION}" --caddy-version "${CADDY_VERSION}" \
    --template scripts/install_bootstrap.sh.in --public-key "${TMP}/test-public-key.pem" \
    --out "${TMP}/dist/install.sh" --primary-base "https://127.0.0.1:${SERVER_PORT}/" \
    --fallback-base "https://127.0.0.1:${SERVER_PORT}/" >/dev/null
bash -n "${TMP}/dist/install.sh"
python3 scripts/plan_panel.py --dist "${TMP}/dist" --version "${VERSION}" \
    --snapshot-tag registry-v1 --out "${TMP}/plan.json" >/dev/null
python3 - "${TMP}/plan.json" "${TMP}/runtime-assets.tsv" <<'PY'
import json
import sys

plan_path, assets_path = sys.argv[1], sys.argv[2]
plan = json.load(open(plan_path, encoding="utf-8"))
rows = [line.rstrip("\n").split("\t") for line in open(assets_path, encoding="utf-8") if line.strip()]
for slug, display_name, repo, upgrade in (
    ("xray", "Xray-core", "XTLS/Xray-core", True),
    ("caddy", "Caddy Web Server", "caddyserver/caddy", False),
):
    selected = [row for row in rows if row[0] == slug]
    versions = {row[2] for row in selected}
    if len(versions) != 1:
        raise SystemExit(f"expected one signed version for {slug}, got {sorted(versions)}")
    plan["packages"].append({
        "slug": slug,
        "display_name": display_name,
        "repo": repo,
        "version": selected[0][2],
        "policy": "latest",
        "upgrade": upgrade,
        "assets": {row[1]: {"filename": row[3]} for row in selected},
    })
with open(plan_path, "w", encoding="utf-8", newline="\n") as handle:
    json.dump(plan, handle, ensure_ascii=False, indent=2)
    handle.write("\n")
PY
python3 scripts/finalize_manifest.py --dist "${TMP}/dist" --plan "${TMP}/plan.json" \
    --out "${TMP}/dist/deps-manifest.json" --sequence 1 >/dev/null
openssl pkeyutl -sign -inkey "${TMP}/test-signing-key.pem" -rawin \
    -in "${TMP}/dist/deps-manifest.json" -out "${TMP}/manifest.sig.bin" >/dev/null 2>&1
base64 -w0 "${TMP}/manifest.sig.bin" > "${TMP}/dist/deps-manifest.sig"
printf '\n' >> "${TMP}/dist/deps-manifest.sig"

step "serve the test release over loopback HTTPS only"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=VPS Hub CI Test CA' \
    -keyout "${TMP}/ca.key" -out "${TMP}/ca.crt" \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
    -keyout "${TMP}/server.key" -out "${TMP}/server.csr" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "${TMP}/server.ext"
openssl x509 -req -in "${TMP}/server.csr" -CA "${TMP}/ca.crt" -CAkey "${TMP}/ca.key" \
    -CAcreateserial -CAserial "${TMP}/ca.srl" -days 1 -sha256 -extfile "${TMP}/server.ext" -out "${TMP}/server.crt" >/dev/null 2>&1
python3 - "${TMP}/dist" "${TMP}/server.crt" "${TMP}/server.key" "${SERVER_PORT}" >"${TMP}/https.log" 2>&1 <<'PY' &
import functools
import http.server
import os
import ssl
import sys

directory, cert, key, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
os.chdir(directory)
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile=cert, keyfile=key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
SERVER_PID=$!
ready=0
for _ in $(seq 1 60); do
    if curl --fail --silent --show-error --max-time 2 --cacert "${TMP}/ca.crt" \
        "https://127.0.0.1:${SERVER_PORT}/deps-manifest.json" -o /dev/null 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "${ready}" == 1 ]] || { cat "${TMP}/https.log"; fail "loopback HTTPS release server did not become ready"; }

step "run bootstrap and installer through a real pseudo-terminal"
ENTRY="m3-e2e-$(openssl rand -hex 4)"
USERNAME="admin"
PASSWORD="$(openssl rand -hex 12)Aa1!"
CONSOLE="${TMP}/install.console.log"
set +e
printf '%s\n%s\n%s\n%s\n%s\n' "${PANEL_PORT}" "${ENTRY}" "${USERNAME}" "${PASSWORD}" "${PASSWORD}" | \
    python3 scripts/ci_ptydrive.py --log "${CONSOLE}" --timeout 180 \
    --expect '1/4 HTTPS 端口' --expect '2/4 入口路径' --expect '3/4 管理员用户名' \
    --expect '4/4 管理员密码' --expect '请再次输入管理员密码' -- \
    sudo -n env CURL_CA_BUNDLE="${TMP}/ca.crt" SSL_CERT_FILE="${TMP}/ca.crt" bash "${TMP}/dist/install.sh" \
    > "${TMP}/driver.stdout" 2> "${TMP}/driver.stderr"
install_rc=$?
set -e
if [[ "${install_rc}" -ne 0 ]]; then
    if grep -Fq -- "${PASSWORD}" "${CONSOLE}" 2>/dev/null; then
        printf 'installer output contains the test password; refusing to print it\n' >&2
    else
        cat "${CONSOLE}" >&2 || true
        cat "${TMP}/driver.stdout" >&2 || true
        cat "${TMP}/driver.stderr" >&2 || true
    fi
    fail "official bootstrap/installer chain exited with ${install_rc}"
fi

PLAIN="${TMP}/install.console.txt"
python3 - "${CONSOLE}" "${PLAIN}" <<'PY'
import re
import sys

raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)
open(sys.argv[2], "w", encoding="utf-8", newline="\n").write(plain)
PY
grep -Fq -- "https://" "${PLAIN}" || fail "login card has no HTTPS URL"
grep -Fq -- ":${PANEL_PORT}/${ENTRY}/" "${PLAIN}" || fail "login card does not contain selected port and entry"
grep -Fq -- "管理员用户名： ${USERNAME}" "${PLAIN}" || fail "login card missing administrator username"
grep -Fq -- "${PASSWORD}" "${PLAIN}" || fail "login card missing generated/manual test password"
[[ "$(grep -Fo -- "${PASSWORD}" "${PLAIN}" | wc -l)" == 1 ]] || fail "test password appeared more than once in installer terminal output"
for text in '自签证书说明' '继续前往' 'sudo systemctl status vpshub.service' 'sudo systemctl restart vpshub.service' \
    'curl -k https://<你的公网IP>:'"${PANEL_PORT}"'/healthz' '公网是否可访问尚未验证' '密码只显示一次' \
    '已安装并运行' 'Xray '"${XRAY_VERSION}"'：监听 TCP 443' 'Caddy '"${CADDY_VERSION}"'：仅监听本机回环 127.0.0.1:8443' \
    '已关闭自动 HTTPS' '尚未配置任何代理节点' '入站放行 TCP '"${PANEL_PORT}"' 和 TCP 443' '安装器不监听 TCP 80'; do
    grep -Fq -- "${text}" "${PLAIN}" || fail "login card missing required text: ${text}"
done
if grep -Eiq 'vless://|vmess://|trojan://|reality|x25519|shortid|节点已可用' "${PLAIN}"; then
    fail "installer terminal output contains forbidden node credential/link wording"
fi
if grep -R -Fq -- "${PASSWORD}" /opt/vpshub /etc/vpshub /var/lib/vpshub 2>/dev/null; then
    fail "plaintext password was found in installed program/config/data files"
fi
sudo journalctl -u vpshub.service -o cat --no-pager 2>/dev/null | grep -Fq -- "${PASSWORD}" && fail "password appeared in the service journal"
printf 'M3_LOGIN_CARD_AND_NO_PASSWORD_AT_REST=passed\n'

step "verify real systemd service, certificate, files and resource gate"
sudo systemctl is-active --quiet vpshub.service || fail "vpshub.service is not active"
sudo systemctl is-enabled --quiet vpshub.service || fail "vpshub.service is not enabled"
sudo systemd-analyze verify /etc/systemd/system/vpshub.service || fail "systemd-analyze verify rejected the installed unit"
sudo systemd-analyze verify /etc/systemd/system/xray.service || fail "systemd-analyze verify rejected xray.service"
sudo systemd-analyze verify /etc/systemd/system/caddy.service || fail "systemd-analyze verify rejected caddy.service"
# /etc/vpshub/tls is intentionally 0750 root:vpshub; the unprivileged CI user
# must not be given access to that directory. Copy only the public certificate
# to a private test file for curl/Python trust-anchor checks.
CLIENT_CA="${TMP}/installed-server.crt"
sudo cp /etc/vpshub/tls/server.crt "${CLIENT_CA}"
sudo chown "$(id -u):$(id -g)" "${CLIENT_CA}"
chmod 0600 "${CLIENT_CA}"
if ! curl --fail --silent --show-error --max-time 5 --cacert "${CLIENT_CA}" \
    "https://127.0.0.1:${PANEL_PORT}/healthz" -o "${TMP}/health.body" 2> "${TMP}/curl.err"; then
    fail "curl with the installed certificate failed: $(tr '\n' ' ' < "${TMP}/curl.err" | cut -c1-400)"
fi
grep -Fq '"status":"ok"' "${TMP}/health.body" || fail "installed /healthz returned an unexpected body"

assert_mode() {
    local path="$1" want="$2" actual
    actual="$(sudo stat -c '%a %U:%G' "${path}")"
    [[ "${actual}" == "${want}" ]] || fail "${path} mode/owner is '${actual}', expected '${want}'"
    printf '%s %s OK\n' "${path}" "${actual}"
}
assert_mode /opt/vpshub '755 root:root'
assert_mode /opt/vpshub/vpshub '755 root:root'
assert_mode /var/lib/vpshub '700 vpshub:vpshub'
assert_mode /var/lib/vpshub/panel.db '600 vpshub:vpshub'
assert_mode /var/lib/vpshub/master.key '600 vpshub:vpshub'
assert_mode /etc/vpshub '755 root:root'
assert_mode /etc/vpshub/tls '750 root:vpshub'
assert_mode /etc/vpshub/tls/server.crt '644 root:root'
assert_mode /etc/vpshub/tls/server.key '640 root:vpshub'
assert_mode /etc/systemd/system/vpshub.service '644 root:root'
assert_mode /opt/vpshub/xray '755 root:root'
assert_mode /opt/vpshub/xray/xray '755 root:root'
assert_mode /opt/vpshub/xray/geoip.dat '644 root:root'
assert_mode /opt/vpshub/xray/geosite.dat '644 root:root'
assert_mode /opt/vpshub/xray/LICENSE '644 root:root'
assert_mode /opt/vpshub/caddy '755 root:root'
assert_mode /opt/vpshub/caddy/caddy '755 root:root'
assert_mode /opt/vpshub/caddy/LICENSE '644 root:root'
assert_mode /etc/vpshub/xray '750 root:xray'
assert_mode /etc/vpshub/xray/placeholder.json '640 root:xray'
assert_mode /etc/vpshub/caddy '750 root:caddy'
assert_mode /etc/vpshub/caddy/placeholder.json '640 root:caddy'
assert_mode /etc/systemd/system/xray.service '644 root:root'
assert_mode /etc/systemd/system/caddy.service '644 root:root'

MAIN_PID="$(sudo systemctl show -p MainPID --value vpshub.service)"
[[ "${MAIN_PID}" =~ ^[1-9][0-9]*$ ]] || fail "could not read real service MainPID"
rss_kib="$(sudo awk '/^VmRSS:/ {print $2}' "/proc/${MAIN_PID}/status")"
[[ "${rss_kib}" =~ ^[0-9]+$ ]] || fail "could not parse installed service VmRSS"
echo "M3_UBUNTU_E2E_IDLE_RSS_KIB=${rss_kib}"
(( rss_kib <= 81920 )) || fail "installed service idle RSS ${rss_kib} KiB exceeds 80 MiB"
printf 'M3_SYSTEMD_ISOLATION_RSS_AND_TLS_HEALTH=passed\n'

step "verify real Xray/Caddy services, sockets, inert configs, licenses and resources"
sudo python3 scripts/ci_verify_m5_runtime.py --panel-port "${PANEL_PORT}" \
    --require-port-80-free --json-out "${TMP}/m5-runtime.json" \
    || fail "real Xray/Caddy runtime verification failed"
if sudo journalctl -u caddy.service -o cat --no-pager 2>/dev/null | grep -Eiq 'acme|certificate (obtained|management)|obtaining (a )?certificate'; then
    fail "Caddy journal shows unexpected certificate/ACME activity"
fi
XRAY_PID_BEFORE="$(sudo systemctl show -p MainPID --value xray.service)"
CADDY_PID_BEFORE="$(sudo systemctl show -p MainPID --value caddy.service)"
sudo systemctl restart xray.service
sudo systemctl restart caddy.service
sleep 1
sudo systemctl is-active --quiet xray.service || fail "Xray did not return active after restart"
sudo systemctl is-active --quiet caddy.service || fail "Caddy did not return active after restart"
[[ "$(sudo systemctl show -p MainPID --value xray.service)" != "${XRAY_PID_BEFORE}" ]] || fail "Xray PID did not change after restart"
[[ "$(sudo systemctl show -p MainPID --value caddy.service)" != "${CADDY_PID_BEFORE}" ]] || fail "Caddy PID did not change after restart"
sudo python3 scripts/ci_verify_m5_runtime.py --panel-port "${PANEL_PORT}" --require-port-80-free \
    || fail "real Xray/Caddy runtime verification failed after restart"
printf 'M5_REAL_SYSTEMD_PORTS_RESTART_RESOURCES=passed\n'

step "log in with the generated admin password and enroll/use TOTP over HTTPS"
printf '%s\n' "${PASSWORD}" | python3 scripts/ci_login_verify.py \
    --origin "https://127.0.0.1:${PANEL_PORT}" --entry "${ENTRY}" --username "${USERNAME}" \
    --cafile "${CLIENT_CA}" || fail "real HTTPS password + TOTP login verification failed"

step "rerun installer against existing data: must refuse, preserve data and keep service"
before_db="$(sudo sha256sum /var/lib/vpshub/panel.db | awk '{print $1}')"
before_key="$(sudo sha256sum /var/lib/vpshub/master.key | awk '{print $1}')"
REFUSAL="${TMP}/refusal.console.log"
set +e
sudo -n env CURL_CA_BUNDLE="${TMP}/ca.crt" SSL_CERT_FILE="${TMP}/ca.crt" bash "${TMP}/dist/install.sh" \
    > "${REFUSAL}" 2>&1 < /dev/null
refusal_rc=$?
set -e
if [[ "${refusal_rc}" -eq 0 ]]; then
    fail "second install unexpectedly succeeded"
fi
if grep -Fq -- 'ShouldNotBeUsed!9' "${REFUSAL}" 2>/dev/null; then
    fail "refused rerun echoed an input password"
fi
grep -Fq -- '检测到已有 VPS Hub 安装或遗留路径' "${REFUSAL}" || fail "rerun refusal did not explain existing installation"
sudo systemctl is-active --quiet vpshub.service || fail "service was disturbed by refused rerun"
sudo systemctl is-active --quiet xray.service || fail "xray.service was disturbed by refused rerun"
sudo systemctl is-active --quiet caddy.service || fail "caddy.service was disturbed by refused rerun"
[[ "$(sudo sha256sum /var/lib/vpshub/panel.db | awk '{print $1}')" == "${before_db}" ]] || fail "panel.db changed during refused rerun"
[[ "$(sudo sha256sum /var/lib/vpshub/master.key | awk '{print $1}')" == "${before_key}" ]] || fail "master.key changed during refused rerun"
printf 'M3_EXISTING_INSTALL_REFUSAL_PRESERVED_DATA=passed\n'

step "all real Ubuntu installer E2E checks passed"
printf 'M3_UBUNTU_REAL_INSTALL_E2E_OK version=%s\n' "${VERSION}"
