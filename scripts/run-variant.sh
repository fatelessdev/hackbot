#!/usr/bin/env bash
# Isolated launcher for running any Hackbot v8 experiment worktree without colliding with
# systemd's ~/.local/share/hackbot/hunt.sqlite or /run/hackbot/hb.sock.
#
# Usage:
#   scripts/run-variant.sh <var-04-solo|var-06-decompile|var-07-graph> <hb subcommand...>
# Example:
#   scripts/run-variant.sh var-06-decompile hq add-web --handle acme --url https://app.acme.test -H "X-YesWeHack: handle"
#   scripts/run-variant.sh var-06-decompile stage0 tgt_acme
#   scripts/run-variant.sh var-06-decompile daemon
#   scripts/run-variant.sh var-06-decompile orchestrator --target tgt_acme

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <var-04-solo|var-06-decompile|var-07-graph> <hb args...>" >&2
    exit 2
fi

VARIANT="$1"
shift

case "$VARIANT" in
    var-04-solo|var-06-decompile|var-07-graph) ;;
    *)
        echo "Unknown variant '$VARIANT' (expected var-04-solo, var-06-decompile, or var-07-graph)" >&2
        exit 2
        ;;
esac

WORKTREE_ROOT="${HACKBOT_WORKTREES_DIR:-$HOME/hackbot-worktrees}/$VARIANT"
if [[ ! -d "$WORKTREE_ROOT/src/hackbot" ]]; then
    echo "Worktree not found: $WORKTREE_ROOT/src/hackbot" >&2
    exit 1
fi

VENV_PY="${HACKBOT_VENV_PY:-$HOME/hackbot/.venv/bin/python}"
EXP_DATA="$HOME/.local/share/hackbot-exp/$VARIANT"
mkdir -p "$EXP_DATA" "$WORKTREE_ROOT/var/logs" "$WORKTREE_ROOT/var/flows" "$WORKTREE_ROOT/var/twins" "$WORKTREE_ROOT/work"
# Share read-only synced bounty catalog cache while keeping hunt.sqlite strictly isolated per variant.
if [[ -d "$HOME/.local/share/hackbot/catalog" && ! -e "$EXP_DATA/catalog" ]]; then
    ln -s "$HOME/.local/share/hackbot/catalog" "$EXP_DATA/catalog"
fi

export PYTHONPATH="$WORKTREE_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
export HACKBOT_REPO_ROOT="$WORKTREE_ROOT"
export HACKBOT_DATA_DIR="$EXP_DATA"
export HACKBOT_VAR_DIR="$WORKTREE_ROOT/var"
export HACKBOT_WORK_DIR="$WORKTREE_ROOT/work"
export HB_SOCKET="${HB_SOCKET:-/tmp/hackbot-$VARIANT.sock}"
export HACKBOT_STAGE0_LIVE="${HACKBOT_STAGE0_LIVE:-1}"
export HACKBOT_WEB_PROXY="${HACKBOT_WEB_PROXY:-1}"
# Keep DeepSeek V4.1 Flash High testing mode unless HACKBOT_PROD_MODELS=1 is explicitly set by the operator.
export HACKBOT_PROD_MODELS="${HACKBOT_PROD_MODELS:-0}"

# Convenience subcommand: `run-variant.sh <variant> web-shell <target_id> <cmd...>`
# Exports HTTP_PROXY/HTTPS_PROXY/SSL_CERT_FILE from `<work>/<tid>/shared/proxy.json` so native curl/python3/browser
# run transparently through Hackbot's Scope/Rate/Header/Flow Proxy!
if [[ "$1" == "web-shell" ]]; then
    shift
    if [[ $# -lt 2 ]]; then
        echo "Usage: $0 $VARIANT web-shell <target_id> <command...>" >&2
        exit 2
    fi
    TID="$1"
    shift
    PJSON="$HACKBOT_WORK_DIR/$TID/shared/proxy.json"
    if [[ ! -f "$PJSON" ]]; then
        echo "Proxy not running for $TID (missing $PJSON). Start with: $0 $VARIANT proxy --target $TID" >&2
        exit 1
    fi
    eval "$("$VENV_PY" -c '
import json, shlex, sys
from pathlib import Path
from hackbot.surfaces.web.proxy import proxy_env_vars
d = json.loads(Path(sys.argv[1]).read_text())
for k, v in proxy_env_vars(d["proxy_url"], Path(d["ca_bundle"]), allow_local_fixture_scope=bool(d.get("allow_local_fixture_scope"))).items():
    print(f"export {k}={shlex.quote(v)}")
' "$PJSON")"
    exec "$@"
fi

exec "$VENV_PY" -m hackbot.cli "$@"
