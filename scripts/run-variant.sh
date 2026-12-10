#!/usr/bin/env bash
# Isolated launcher for running any in-repo Hackbot v8 web variant directly from this repository
# without colliding with systemd's ~/.local/share/hackbot/hunt.sqlite or /run/hackbot/hb.sock.
#
# Usage:
#   scripts/run-variant.sh <var-04-solo|solo|var-08-relay|relay|template-1> <hb subcommand...>
# Example:
#   scripts/run-variant.sh var-08-relay hq add-web --handle acme --url https://app.acme.test -H "X-YesWeHack: handle"
#   scripts/run-variant.sh var-08-relay stage0 tgt_acme
#   scripts/run-variant.sh var-08-relay daemon
#   scripts/run-variant.sh var-08-relay orchestrator --target tgt_acme

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <var-04-solo|solo|var-08-relay|relay|template-1> <hb args...>" >&2
    exit 2
fi

RAW_VARIANT="$1"
shift

case "$RAW_VARIANT" in
    solo|var-04|var-04-solo) VARIANT="var-04-solo" ;;
    relay|var-08|var-08-relay) VARIANT="var-08-relay" ;;
    template-1|template1|staged) VARIANT="template-1" ;;
    *)
        echo "Unknown variant '$RAW_VARIANT' (expected var-04-solo|solo, var-08-relay|relay, or template-1)" >&2
        exit 2
        ;;
esac

REPO_ROOT="${HACKBOT_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
VENV_PY="${HACKBOT_VENV_PY:-$REPO_ROOT/.venv/bin/python}"
EXP_ROOT="${HACKBOT_EXP_DIR:-$HOME/.local/share/hackbot-exp}/$VARIANT"
EXP_DATA="$EXP_ROOT/data"
mkdir -p "$EXP_DATA" "$EXP_ROOT/var/logs" "$EXP_ROOT/var/flows" "$EXP_ROOT/var/twins" "$EXP_ROOT/work"
# Share read-only synced bounty catalog cache while keeping hunt.sqlite strictly isolated per variant.
if [[ -d "$HOME/.local/share/hackbot/catalog" && ! -e "$EXP_DATA/catalog" ]]; then
    ln -s "$HOME/.local/share/hackbot/catalog" "$EXP_DATA/catalog"
fi

export PYTHONPATH="$REPO_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
export HACKBOT_REPO_ROOT="$REPO_ROOT"
export HACKBOT_WEB_VARIANT="$VARIANT"
export HACKBOT_DATA_DIR="$EXP_DATA"
export HACKBOT_VAR_DIR="$EXP_ROOT/var"
export HACKBOT_WORK_DIR="$EXP_ROOT/work"
export HB_SOCKET="${HB_SOCKET:-/tmp/hackbot-$VARIANT.sock}"
export HACKBOT_STAGE0_LIVE="${HACKBOT_STAGE0_LIVE:-1}"
export HACKBOT_WEB_PROXY="${HACKBOT_WEB_PROXY:-1}"
# Keep DeepSeek V4.1 Flash testing mode unless HACKBOT_PROD_MODELS=1 is explicitly set by the operator.
export HACKBOT_PROD_MODELS="${HACKBOT_PROD_MODELS:-0}"

# Convenience subcommand: `run-variant.sh <variant> web-shell <target_id> <cmd...>`
if [[ "$1" == "web-shell" ]]; then
    shift
    if [[ $# -lt 2 ]]; then
        echo "Usage: $0 $VARIANT web-shell <target_id> <command...>" >&2
        exit 2
    fi
    TID="$1"
    shift
    PJSON="$HACKBOT_VAR_DIR/proxies/$TID.json"
    if [[ ! -f "$PJSON" || -L "$PJSON" ]]; then
        echo "Proxy not running for $TID (missing $PJSON). Start with: $0 $VARIANT proxy --target $TID" >&2
        exit 1
    fi
    PROXY_EXPORTS="$("$VENV_PY" -c '
import json, shlex, sys
from pathlib import Path
from hackbot.core.config import HackbotConfig
from hackbot.surfaces.web.proxy import proxy_env_vars, validate_proxy_ca_bundle, validate_proxy_url
cfg = HackbotConfig()
p = Path(sys.argv[1])
if p.is_symlink():
    raise SystemExit(f"refusing symlink proxy state: {p}")
d = json.loads(p.read_text(encoding="utf-8"))
validate_proxy_url(str(d["proxy_url"]))
ca_bundle = validate_proxy_ca_bundle(cfg, str(d["ca_bundle"]))
for k, v in proxy_env_vars(str(d["proxy_url"]), ca_bundle, allow_local_fixture_scope=bool(d.get("allow_local_fixture_scope"))).items():
    print(f"export {k}={shlex.quote(v)}")
' "$PJSON")"
    eval "$PROXY_EXPORTS"
    exec "$@"
fi

exec "$VENV_PY" -m hackbot.cli "$@"
