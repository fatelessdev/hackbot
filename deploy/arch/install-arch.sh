#!/usr/bin/env bash
# Hackbot Phase 1 — Arch Linux bring-up.
# Review before running. Idempotent. Run as your normal user (sudo is invoked where needed).
#
#   cd ~/hackbot && bash deploy/arch/install-arch.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_DIR="${REPO_DIR}/deploy/arch"
DATA_DIR="${HOME}/.local/share/hackbot"
CONF_DIR="${HOME}/.config/hackbot"
UNIT_DIR="${HOME}/.config/systemd/user"
FACTORY_DIR="${HOME}/.factory"
USER_RUNTIME="/run/user/$(id -u)"

log() { printf '[install-arch] %s\n' "$*" >&2; }

# 1. System packages ----------------------------------------------------------
log "installing system packages (python, sqlite, zram-generator, docker)"
sudo pacman -S --needed --noconfirm python python-pip sqlite zram-generator docker docker-compose bubblewrap

# 2. zram swap ------------------------------------------------------------------
log "installing zram-generator config (8 GB zstd)"
sudo install -m 0644 "${DEPLOY_DIR}/zram-generator.conf" /etc/systemd/zram-generator.conf
sudo systemctl daemon-reload
sudo systemctl restart systemd-zram-setup@zram0.service || log "zram restart deferred until reboot"

# 3. Private dirs -----------------------------------------------------------------
log "creating private data/config dirs (0700)"
install -d -m 0700 "${DATA_DIR}" "${DATA_DIR}/artifacts" "${DATA_DIR}/scopes" "${DATA_DIR}/bundles"
install -d -m 0700 "${CONF_DIR}" "${CONF_DIR}/huntdeck"
install -d -m 0755 "${UNIT_DIR}"

# 4. /run/hackbot -> user runtime dir (stable socket path for the Droid sandbox) ---
log "mapping /run/hackbot -> ${USER_RUNTIME}/hackbot via tmpfiles.d"
echo "L+ /run/hackbot - - - - ${USER_RUNTIME}/hackbot" | sudo tee /etc/tmpfiles.d/hackbot.conf >/dev/null
sudo systemd-tmpfiles --create /etc/tmpfiles.d/hackbot.conf

# 5. Python venv --------------------------------------------------------------------
log "creating venv + installing hackbot[browser]"
cd "${REPO_DIR}"
python -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[browser]"
.venv/bin/python -m playwright install chromium

# 6. Byte-compile sanity check (no tests here; run pytest separately) -----------------
.venv/bin/python -m compileall -q hackbot

# 7. systemd --user units ---------------------------------------------------------------
log "installing systemd --user unit + slice"
install -m 0644 "${DEPLOY_DIR}/hackbot-gateway.service" "${UNIT_DIR}/hackbot-gateway.service"
install -m 0644 "${DEPLOY_DIR}/hackbot-heavy.slice" "${UNIT_DIR}/hackbot-heavy.slice"
# Unit expects the checkout at ~/hackbot
if [ "${REPO_DIR}" != "${HOME}/hackbot" ] && [ ! -e "${HOME}/hackbot" ]; then
  ln -s "${REPO_DIR}" "${HOME}/hackbot"
fi
[ -f "${CONF_DIR}/env" ] || install -m 0600 /dev/null "${CONF_DIR}/env"
systemctl --user daemon-reload
systemctl --user enable --now hackbot-gateway.service
loginctl enable-linger "$(id -un)" || true

# 8. Droid sandbox settings ----------------------------------------------------------------
log "merging Droid sandbox settings into ~/.factory/settings.json"
install -d -m 0700 "${FACTORY_DIR}"
if [ -f "${FACTORY_DIR}/settings.json" ]; then
  cp "${FACTORY_DIR}/settings.json" "${FACTORY_DIR}/settings.json.bak.$(date +%s)"
fi
python - "${FACTORY_DIR}/settings.json" "${DEPLOY_DIR}/droid-sandbox-settings.json" <<'PY'
import json, os, sys
dst, src = sys.argv[1], sys.argv[2]
base = {}
if os.path.exists(dst):
    with open(dst, "r", encoding="utf-8") as fh:
        base = json.load(fh)
with open(src, "r", encoding="utf-8") as fh:
    patch = json.load(fh)
base.setdefault("general", {})["sandbox"] = patch["general"]["sandbox"]
fd = os.open(dst, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(base, fh, indent=2)
    fh.write("\n")
PY

# 9. HuntDeck ---------------------------------------------------------------------------------
log "staging HuntDeck compose (127.0.0.1:8088, 512m)"
install -m 0600 "${DEPLOY_DIR}/huntdeck-compose.yml" "${CONF_DIR}/huntdeck/compose.yml"
[ -f "${CONF_DIR}/huntdeck/.env" ] || install -m 0600 /dev/null "${CONF_DIR}/huntdeck/.env"
sudo systemctl enable --now docker.service
log "fill ${CONF_DIR}/huntdeck/.env then: docker compose -f ${CONF_DIR}/huntdeck/compose.yml up -d"

# 10. Smoke (non-network) -------------------------------------------------------------------------
sleep 1
"${REPO_DIR}/.venv/bin/hb" ping || log "gateway not answering yet: journalctl --user -u hackbot-gateway -e"
log "done"
