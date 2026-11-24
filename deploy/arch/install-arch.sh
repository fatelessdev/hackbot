#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLUGIN_DST="${ZERON_DATA_DIR:-$HOME/.daemon}/plugins/hackbot-hq"

echo "[hackbot-arch] Installing required Arch packages..."
sudo pacman -S --needed --noconfirm \
  python python-pip sqlite lsof bubblewrap zram-generator chromium git ripgrep

echo "[hackbot-arch] Configuring zram (8 GB target on 16 GB host)..."
sudo install -Dm644 "${REPO_ROOT}/deploy/arch/zram-generator.conf" /etc/systemd/zram-generator.conf
sudo systemctl daemon-reload
sudo systemctl start systemd-zram-setup@zram0.service || true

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

echo "[hackbot-arch] Exporting DROID_EXECUTABLE for daemon-v2..."
export DROID_EXECUTABLE="${DROID_EXECUTABLE:-$HOME/.local/bin/droid}"
export HB_SOCKET="/run/hackbot/hb.sock"
cat > "$HOME/.config/environment.d/hackbot.conf" <<EOF
DROID_EXECUTABLE=${DROID_EXECUTABLE}
HB_SOCKET=${HB_SOCKET}
EOF
systemctl --user import-environment DROID_EXECUTABLE HB_SOCKET || true

echo "[hackbot-arch] Installing systemd --user unit & slice..."
install -Dm644 "${REPO_ROOT}/deploy/arch/hackbot-heavy.slice" "$HOME/.config/systemd/user/hackbot-heavy.slice"
# The unit names ~/hackbot's venv; point it at this checkout's wherever it lives.
unit_tmp="$(mktemp)"
sed "s#%h/hackbot/.venv#${REPO_ROOT}/.venv#g" "${REPO_ROOT}/deploy/arch/hackbot-gateway.service" > "${unit_tmp}"
install -Dm644 "${unit_tmp}" "$HOME/.config/systemd/user/hackbot-gateway.service"
rm -f "${unit_tmp}"
systemctl --user daemon-reload
systemctl --user enable --now hackbot-gateway.service || true

echo "[hackbot-arch] Staging lean UI-only plugin at ${PLUGIN_DST}..."
install -d -m 0700 "${PLUGIN_DST}"
install -Dm644 "${REPO_ROOT}/plugin/hackbot-hq/zeron-plugin.json" "${PLUGIN_DST}/zeron-plugin.json"
install -Dm644 "${REPO_ROOT}/plugin/hackbot-hq/init.luau" "${PLUGIN_DST}/init.luau"
install -Dm644 "${REPO_ROOT}/plugin/hackbot-hq/zeron.luau" "${PLUGIN_DST}/zeron.luau"
echo "[hackbot-arch] Note: sign plugin with Zeron create_plugin / zeron plugin sign if Zeron strict signing is active."

echo "[hackbot-arch] Linking Hackbot skills into ~/.factory/skills..."
install -d -m 0700 "$HOME/.factory/skills"
ln -sfn "${REPO_ROOT}/skills"/bb-* "$HOME/.factory/skills/"

echo "[hackbot-arch] Done. Verify socket with: ls -l /run/hackbot/hb.sock && ${REPO_ROOT}/.venv/bin/hb status --json"
