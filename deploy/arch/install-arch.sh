#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLUGIN_DST="${ZERON_DATA_DIR:-$HOME/.daemon}/plugins/hackbot-hq"

echo "[hackbot-arch] Installing required Arch packages..."
sudo pacman -S --needed --noconfirm \
  python python-pip sqlite lsof bubblewrap chromium git ripgrep \
  go curl unzip base-devel util-linux \
  clang llvm cmake ninja pkgconf protobuf nodejs npm zig jdk-openjdk maven gradle
# The build tools common targets need (ADR-0011): target setup never has sudo, so they come from here once.
# rustup conflicts with the distro `rust` package; keep an existing rust install as-is.
if ! pacman -Qq rust >/dev/null 2>&1; then
  sudo pacman -S --needed --noconfirm rustup
fi

echo "[hackbot-arch] Creating 0700 state and /run/hackbot directories..."
install -d -m 0700 \
  "$HOME/.local/share/hackbot/bounty-chrome" \
  "$HOME/.local/share/hackbot/bundles" \
  "$HOME/hackbot/var/logs" \
  "$HOME/hackbot/var/twins" \
  "$HOME/hackbot/var/flows" \
  "$HOME/hackbot/work" \
  "$HOME/.config/hackbot" \
  "$HOME/.config/environment.d" \
  "$HOME/.config/systemd/user"

# /run is root-owned tmpfs: a tmpfiles.d rule recreates /run/hackbot on every boot.
echo "d /run/hackbot 0700 ${USER} $(id -gn) -" | sudo tee /etc/tmpfiles.d/hackbot.conf >/dev/null
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hackbot.conf

echo "[hackbot-arch] Creating Python virtualenv and installing hackbot[browser]..."
python -m venv "${REPO_ROOT}/.venv"
"${REPO_ROOT}/.venv/bin/pip" install --upgrade pip
"${REPO_ROOT}/.venv/bin/pip" install -e "${REPO_ROOT}[browser]"

# ---------------------------------------------------------------------------
# Host toolchain for gateway-mediated `hb static` / `hb recon`.
# Binaries live in /opt/hb-tools (read-only bound into bwrap); caches are
# exposed under neutral /opt/hb-cache/* paths so sandboxes never see $HOME.
# ---------------------------------------------------------------------------
HB_TOOLS=/opt/hb-tools
HB_CACHE=/opt/hb-cache
HB_SOLC_VERSIONS="${HB_SOLC_VERSIONS:-0.8.28 0.8.26 0.8.24 0.8.20 0.8.19 0.7.6 0.6.12}"
HB_PD_VERSION="${HB_PD_VERSION:-latest}"

echo "[hackbot-arch] Creating ${HB_TOOLS} and ${HB_CACHE}..."
sudo install -d -m 0755 -o "${USER}" -g "$(id -gn)" "${HB_TOOLS}" "${HB_TOOLS}/bin" "${HB_CACHE}"

echo "[hackbot-arch] Installing Rust stable via rustup..."
if command -v rustup >/dev/null 2>&1; then
  rustup toolchain list | grep -q '^stable' || rustup toolchain install stable --profile minimal
  rustup default stable >/dev/null
fi

echo "[hackbot-arch] Installing Foundry (forge/cast/anvil)..."
if [ ! -x "$HOME/.foundry/bin/foundryup" ]; then
  foundry_installer="$(mktemp)"
  curl -fsSL https://foundry.paradigm.xyz -o "${foundry_installer}"
  FOUNDRY_DIR="$HOME/.foundry" bash "${foundry_installer}"
  rm -f "${foundry_installer}"
fi
if [ ! -x "$HOME/.foundry/bin/forge" ]; then
  FOUNDRY_DIR="$HOME/.foundry" "$HOME/.foundry/bin/foundryup"
fi
# foundryup links bin/* absolutely into $HOME, which sandboxes never see: make them relative.
for link in "$HOME/.foundry/bin"/*; do
  if [ -L "${link}" ]; then ln -sfnr "$(readlink -f "${link}")" "${link}"; fi
done

echo "[hackbot-arch] Installing semgrep, slither-analyzer, solc-select into ${HB_TOOLS}/venv..."
[ -x "${HB_TOOLS}/venv/bin/python" ] || python -m venv "${HB_TOOLS}/venv"
"${HB_TOOLS}/venv/bin/pip" install --quiet --upgrade pip
"${HB_TOOLS}/venv/bin/pip" install --quiet --upgrade semgrep slither-analyzer solc-select
for tool in semgrep slither solc-select solc crytic-compile; do
  if [ -x "${HB_TOOLS}/venv/bin/${tool}" ]; then
    ln -sfn "${HB_TOOLS}/venv/bin/${tool}" "${HB_TOOLS}/bin/${tool}"
  fi
done

echo "[hackbot-arch] Staging offline semgrep rules at ${HB_CACHE}/semgrep-rules..."
if [ -d "${HB_CACHE}/semgrep-rules/.git" ]; then
  git -C "${HB_CACHE}/semgrep-rules" pull --ff-only --quiet || echo "[hackbot-arch] semgrep-rules update skipped"
else
  git clone --depth 1 --quiet https://github.com/semgrep/semgrep-rules "${HB_CACHE}/semgrep-rules"
fi

echo "[hackbot-arch] Pre-fetching solc builds for offline forge (${HB_SOLC_VERSIONS})..."
# svm uses ~/.svm only if it exists, else ~/.local/share/svm: create it before forge runs.
install -d "$HOME/.svm"
solc_tmp="$(mktemp -d)"
mkdir -p "${solc_tmp}/src"
printf '[profile.default]\nsrc = "src"\noffline = false\n' > "${solc_tmp}/foundry.toml"
for ver in ${HB_SOLC_VERSIONS}; do
  if [ -x "$HOME/.svm/${ver}/solc-${ver}" ]; then continue; fi
  printf '// SPDX-License-Identifier: UNLICENSED\npragma solidity %s;\ncontract HbProbe {}\n' "${ver}" > "${solc_tmp}/src/HbProbe.sol"
  (cd "${solc_tmp}" && "$HOME/.foundry/bin/forge" build --use "${ver}" --force >/dev/null 2>&1) \
    || echo "[hackbot-arch] solc ${ver} pre-fetch failed (continuing)"
done
rm -rf "${solc_tmp}"

echo "[hackbot-arch] Installing ProjectDiscovery subfinder, httpx (as pd-httpx), katana..."
install -d "$HOME/go/pkg/mod" "$HOME/go/bin"
if [ ! -x "${HB_TOOLS}/bin/subfinder" ] || [ "${HB_PD_UPGRADE:-0}" = 1 ]; then
  GOBIN="${HB_TOOLS}/bin" go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${HB_PD_VERSION}"
fi
if [ ! -x "${HB_TOOLS}/bin/pd-httpx" ] || [ "${HB_PD_UPGRADE:-0}" = 1 ]; then
  # Renamed so it never shadows the Python httpx CLI.
  GOBIN="${HB_TOOLS}/bin" go install "github.com/projectdiscovery/httpx/cmd/httpx@${HB_PD_VERSION}"
  mv -f "${HB_TOOLS}/bin/httpx" "${HB_TOOLS}/bin/pd-httpx"
fi
if [ ! -x "${HB_TOOLS}/bin/katana" ] || [ "${HB_PD_UPGRADE:-0}" = 1 ]; then
  CGO_ENABLED=1 GOBIN="${HB_TOOLS}/bin" go install "github.com/projectdiscovery/katana/cmd/katana@${HB_PD_VERSION}"
fi

echo "[hackbot-arch] Filling the read-only tools folder ${HB_TOOLS} (ADR-0011)..."
# Sandboxes see ${HB_TOOLS} read-only at /opt/hb-tools and never the Operator's home (~/.cargo can hold a
# crates.io token), so hb, Foundry and Rust are copied here. Rerun this script after changing hackbot/*.py.
install -d "${HB_TOOLS}/bin" "${HB_TOOLS}/rustup"
hb_tmp="$(mktemp -d)"
mkdir "${hb_tmp}/app"
cp -r "${REPO_ROOT}/src/hackbot" "${hb_tmp}/app/hackbot"
find "${hb_tmp}/app" -name __pycache__ -prune -exec rm -rf {} +
printf 'from hackbot.cli import main\nraise SystemExit(main())\n' > "${hb_tmp}/app/__main__.py"
python -m zipapp "${hb_tmp}/app" -p '/usr/bin/python3 -I' -c -o "${HB_TOOLS}/bin/hb"
rm -rf "${hb_tmp}"
for f in forge cast anvil chisel; do
  [ -x "$HOME/.foundry/bin/$f" ] && install -m755 "$HOME/.foundry/bin/$f" "${HB_TOOLS}/bin/$f"
done
# v8 Pruned Web/Decompilation Toolkit (nuclei & webcrack STAY DROPPED)
AGENT_BROWSER_SRC="${AGENT_BROWSER_BIN:-}"
if [ -z "${AGENT_BROWSER_SRC}" ] || [ ! -x "${AGENT_BROWSER_SRC}" ]; then
  AGENT_BROWSER_SRC="$(command -v agent-browser 2>/dev/null || true)"
fi
if [ -z "${AGENT_BROWSER_SRC}" ] || [ ! -x "${AGENT_BROWSER_SRC}" ]; then
  AGENT_BROWSER_SRC="$HOME/Projects/daemon/droid/src/generated/agent-browser/agent-browser"
fi
if [ -x "${AGENT_BROWSER_SRC}" ] && [ "$(readlink -f "${AGENT_BROWSER_SRC}")" != "$(readlink -f "${HB_TOOLS}/bin/agent-browser" 2>/dev/null || echo "${HB_TOOLS}/bin/agent-browser")" ]; then
  install -m755 "${AGENT_BROWSER_SRC}" "${HB_TOOLS}/bin/agent-browser"
fi
if command -v go >/dev/null 2>&1; then
  GOBIN="${HB_TOOLS}/bin" go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
  GOBIN="${HB_TOOLS}/bin" go install github.com/BishopFox/jsluice/cmd/jsluice@latest
  GOBIN="${HB_TOOLS}/bin" go install github.com/lc/gau/v2/cmd/gau@latest
fi
if command -v npm >/dev/null 2>&1; then
  install -d "${HB_TOOLS}/node"
  npm --prefix "${HB_TOOLS}/node" install --no-audit --no-fund @wakaru/cli @ast-grep/cli
  ln -sfn "${HB_TOOLS}/node/node_modules/.bin/wakaru" "${HB_TOOLS}/bin/wakaru"
  if [ -x "${HB_TOOLS}/node/node_modules/@ast-grep/cli-linux-x64-gnu/ast-grep" ]; then
    ln -sfn "${HB_TOOLS}/node/node_modules/@ast-grep/cli-linux-x64-gnu/ast-grep" "${HB_TOOLS}/bin/ast-grep"
    ln -sfn "${HB_TOOLS}/bin/ast-grep" "${HB_TOOLS}/bin/sg"
  fi
fi
# rustup is one binary that acts as cargo, rustc, ... by the name it's called with.
install -m755 "$HOME/.cargo/bin/rustup" "${HB_TOOLS}/bin/rustup"
for p in cargo rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver rust-gdb rust-lldb; do
  ln -sfn rustup "${HB_TOOLS}/bin/$p"
done
# The Rust toolchains, read-only; each program cache links to them (hackbot/cache.py).
rsync -a --delete --exclude downloads/ --exclude tmp/ "$HOME/.rustup/" "${HB_TOOLS}/rustup/"
# The hackbot-hq plugin runs hb by name from the login shell's PATH.
install -d "$HOME/.local/bin"
ln -sfn "${REPO_ROOT}/.venv/bin/hb" "$HOME/.local/bin/hb"

echo "[hackbot-arch] Linking hb static's rule and solc folders under ${HB_CACHE}..."
for pair in "solc:$HOME/.svm"; do
  name="${pair%%:*}"
  src="${pair#*:}"
  [ -e "${src}" ] || install -d "${src}"
  ln -sfn "${src}" "${HB_CACHE}/${name}"
done

echo "[hackbot-arch] Exporting DROID_EXECUTABLE for daemon-v2..."
export DROID_EXECUTABLE="${DROID_EXECUTABLE:-$HOME/.local/bin/droid}"
export HB_SOCKET="/run/hackbot/hb.sock"
cat > "$HOME/.config/environment.d/hackbot.conf" <<EOF
DROID_EXECUTABLE=${DROID_EXECUTABLE}
HB_SOCKET=${HB_SOCKET}
EOF
systemctl --user import-environment DROID_EXECUTABLE HB_SOCKET || true

echo "[hackbot-arch] Installing systemd --user unit & slices..."
install -Dm644 "${REPO_ROOT}/deploy/arch/hackbot-heavy.slice" "$HOME/.config/systemd/user/hackbot-heavy.slice"
install -Dm644 "${REPO_ROOT}/deploy/arch/hackbot-control.slice" "$HOME/.config/systemd/user/hackbot-control.slice"
# The unit names ~/hackbot's venv; point it at this checkout's wherever it lives.
unit_tmp="$(mktemp)"
sed "s#%h/hackbot/.venv#${REPO_ROOT}/.venv#g" "${REPO_ROOT}/deploy/arch/hackbot-gateway.service" > "${unit_tmp}"
install -Dm644 "${unit_tmp}" "$HOME/.config/systemd/user/hackbot-gateway.service"
rm -f "${unit_tmp}"
# Hackbot's loop: installed, not started. Hackbot HQ starts it, and nothing hunts until it says so.
unit_tmp="$(mktemp)"
sed "s#%h/hackbot/.venv#${REPO_ROOT}/.venv#g" "${REPO_ROOT}/deploy/arch/hackbot-orchestrator.service" > "${unit_tmp}"
install -Dm644 "${unit_tmp}" "$HOME/.config/systemd/user/hackbot-orchestrator.service"
rm -f "${unit_tmp}"
systemctl --user daemon-reload
systemctl --user enable --now hackbot-gateway.service || true

echo "[hackbot-arch] Staging lean UI-only plugin at ${PLUGIN_DST}..."
install -d -m 0700 "${PLUGIN_DST}"
install -m644 "${REPO_ROOT}"/hq-plugin/*.luau "${PLUGIN_DST}/"
# A signature you put there ("It's mine" in Daemon) is kept; Daemon signs the new files again itself.
/usr/bin/python3 -I - "${REPO_ROOT}/hq-plugin/zeron-plugin.json" "${PLUGIN_DST}/zeron-plugin.json" <<'PY'
import json, os, pathlib, sys
src, dst = map(pathlib.Path, sys.argv[1:])
new = json.loads(src.read_text(encoding="utf-8"))
try:
    old = json.loads(dst.read_text(encoding="utf-8"))
except (OSError, ValueError):
    old = {}
if {k: v for k, v in old.items() if k not in ("signature", "author")} != new:
    new.update({k: old[k] for k in ("author", "signature") if k in old})
    tmp = dst.with_name(".zeron-plugin.json.new")
    tmp.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
    tmp.chmod(0o644)
    os.replace(tmp, dst)
PY
echo "[hackbot-arch] First install: allow Hackbot HQ in Daemon with \"It's mine...\" then \"Sign as mine\", so updates don't ask again."

echo "[hackbot-arch] Linking Hackbot skills into ~/.factory/skills..."
install -d -m 0700 "$HOME/.factory/skills"
for skill_dir in "${REPO_ROOT}/skills"/bb-*; do
  [[ -d "$skill_dir" && -f "$skill_dir/SKILL.md" ]] || continue
  ln -sfn "$skill_dir" "$HOME/.factory/skills/$(basename "$skill_dir")"
done
rm -f "$HOME/.factory/skills/archived" "$HOME/.factory/skills/bb-hunt-web"

echo "[hackbot-arch] Host tools: $(ls "${HB_TOOLS}/bin" | tr '\n' ' ')"
echo "[hackbot-arch] Optional: put subfinder API keys in $HOME/.config/hackbot/subfinder-provider-config.yaml (bound read-only into recon sandboxes)."
echo "[hackbot-arch] Done. Verify socket with: ls -l /run/hackbot/hb.sock && ${REPO_ROOT}/.venv/bin/hb status --json"
