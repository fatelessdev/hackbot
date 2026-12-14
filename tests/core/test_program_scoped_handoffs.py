"""Tests for program-scoped auth state, --program target linking, and deterministic static route handoffs."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from hackbot import cli
from hackbot.core.config import HackbotConfig, get_config, set_config
from hackbot.core.models import ActorObject
from hackbot.core.store import HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.runtime import hq
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web.proxy import WebScopeProxy


def _mk_cfg(tmp_path: Path) -> HackbotConfig:
    return HackbotConfig(
        data_dir=tmp_path / "data",
        var_dir=tmp_path / "var",
        work_dir=tmp_path / "work",
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@acme.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "README.md").write_text("# acme\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def test_hq_and_cli_program_linking_registers_distinct_targets_under_one_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _mk_cfg(tmp_path)
    monkeypatch.setenv("HACKBOT_DATA_DIR", str(cfg.data_dir))
    monkeypatch.setenv("HACKBOT_VAR_DIR", str(cfg.var_dir))
    monkeypatch.setenv("HACKBOT_WORK_DIR", str(cfg.work_dir))
    prev = get_config()
    set_config(cfg)
    try:
        repo = tmp_path / "acme"
        _init_git_repo(repo)

        # 1. Create web target via CLI `hb hq add-web`
        rc1 = cli.main(["hq", "add-web", "--handle", "acme", "--url", "https://api.acme.test"])
        assert rc1 == 0
        out1 = json.loads(capsys.readouterr().out)
        assert out1["ok"] is True
        assert out1["program"] == "prg_acme"
        assert out1["target"] == "tgt_acme"

        # 2. Link code repo to existing program via CLI `hb hq add <repo> --program prg_acme`
        rc2 = cli.main(["hq", "add", str(repo), "--program", "prg_acme"])
        assert rc2 == 0
        out2 = json.loads(capsys.readouterr().out)
        assert out2["ok"] is True
        assert out2["program"] == "prg_acme"
        assert out2["target"] == "tgt_acme_code"
        assert out2["target"] != out1["target"]

        # 3. Link a second web target to the same program via `hb hq add-web --program prg_acme`
        rc3 = cli.main(["hq", "add-web", "--program", "prg_acme", "--url", "https://admin.acme.test"])
        assert rc3 == 0
        out3 = json.loads(capsys.readouterr().out)
        assert out3["ok"] is True
        assert out3["program"] == "prg_acme"
        assert out3["target"] == "tgt_acme_web"
        assert out3["in_scope_count"] == 2

        # 4. Missing program fails closed
        rc_bad = cli.main(["hq", "add", str(repo), "--program", "prg_missing"])
        assert rc_bad == 1
        out_bad = json.loads(capsys.readouterr().out)
        assert out_bad["ok"] is False
        assert "not found" in out_bad["error"]
    finally:
        set_config(prev)

    # Verify DB has exactly ONE program row and three distinct targets under prg_acme
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        progs = store.conn.execute("SELECT program_id, scope_json FROM programs").fetchall()
        assert len(progs) == 1
        assert progs[0]["program_id"] == "prg_acme"
        scope = json.loads(progs[0]["scope_json"])
        assert set(scope["include"]) == {"https://api.acme.test", "https://admin.acme.test"}

        tids = [
            (r["target_id"], r["surface_type"], r["program_id"])
            for r in store.conn.execute("SELECT target_id, surface_type, program_id FROM targets ORDER BY target_id").fetchall()
        ]
        assert tids == [
            ("tgt_acme", "web", "prg_acme"),
            ("tgt_acme_code", "code", "prg_acme"),
            ("tgt_acme_web", "web", "prg_acme"),
        ]
    finally:
        store.close()


def test_code_prepare_exports_static_routes_hosts_graphql_and_auth_facts_to_web_dossier(tmp_path: Path) -> None:
    cfg = _mk_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        repo = tmp_path / "acme-backend"
        _init_git_repo(repo)
        (repo / "app.py").write_text(
            """
from fastapi import FastAPI, Depends
from fastapi.security import OAuth2PasswordBearer
import jwt

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")
BASE_URL = "https://api.acme.test/v1"

def get_current_user(token: str = Depends(oauth2_scheme)):
    return jwt.decode(token, "secret", algorithms=["HS256"])

@app.get("/api/v1/orders/<int:order_id>")
def get_order(order_id: int, user=Depends(get_current_user)):
    return {"id": order_id}

@app.post("/api/v1/invoices/:invoice_id/export")
def export_invoice(invoice_id: str):
    return {"ok": True}
""",
            encoding="utf-8",
        )
        (repo / "schema.graphql").write_text(
            """
type Query {
  currentAccount(id: ID!): Account
}
type Mutation {
  transferFunds(amount: Int!): Boolean
}
""",
            encoding="utf-8",
        )
        (repo / "pages" / "api" / "billing").mkdir(parents=True)
        (repo / "pages" / "api" / "billing" / "[customerId].ts").write_text(
            "export default function handler(req, res) { res.json({ ok: true }); }\n",
            encoding="utf-8",
        )

        web_res = hq.add_web_target(store, cfg, handle="acme", urls=["https://api.acme.test"])
        code_res = hq.add_target(store, cfg, repo, "acme", program_id=web_res["program"])

        # Prepare code target -> deterministic zero-LLM extraction into twins + facts
        prep_code = driver_for("code").prepare(cfg, store, code_res["target"])
        assert prep_code["static_surface"]["routes"] >= 3
        assert prep_code["static_surface"]["graphql_ops"] >= 2
        assert prep_code["static_surface"]["auth_hints"] >= 1

        routes_file = cfg.twins_dir / store.twin_key(web_res["program"]) / "routes.txt"
        assert routes_file.is_file()
        routes = store.read_twin_sidecar(web_res["program"], "routes")
        assert "/api/v1/orders/{order_id}" in routes
        assert "/api/v1/invoices/{invoice_id}/export" in routes
        assert "/api/billing/{customerId}" in routes

        hosts = store.read_twin_sidecar(web_res["program"], "hosts")
        assert "api.acme.test" in hosts

        gql = store.read_twin_sidecar(web_res["program"], "graphql_ops")
        assert "query currentAccount" in gql
        assert "mutation transferFunds" in gql

        facts = store.conn.execute(
            "SELECT fact_kind, summary FROM facts WHERE program_id=? AND superseded_by IS NULL",
            ("prg_acme",),
        ).fetchall()
        kinds = {r["fact_kind"] for r in facts}
        assert "auth" in kinds
        assert "endpoint" in kinds

        # Re-running prepare is idempotent (no duplicate facts)
        fact_count_before = len(facts)
        driver_for("code").prepare(cfg, store, code_res["target"])
        fact_count_after = store.conn.execute(
            "SELECT COUNT(*) AS c FROM facts WHERE program_id=? AND superseded_by IS NULL",
            ("prg_acme",),
        ).fetchone()["c"]
        assert fact_count_after == fact_count_before

        # Save a session + actor object on the code target (or sibling target) and verify web dossier renders all of it
        store.save_session(code_res["target"], "user_a", cookies={"sid": "acme_cookie_a"}, headers={"X-Tenant": "a"})
        store.insert_actor_object(
            ActorObject(
                obj_id=new_ulid("obj_"),
                target_id=code_res["target"],
                actor="user_a",
                entity_type="order",
                field_name="order_id",
                value="ord_9981",
                created_at=utc_now_iso(),
            )
        )

        web_prep = driver_for("web").prepare(cfg, store, web_res["target"])
        dossier_text = Path(web_prep["dossier_path"]).read_text(encoding="utf-8")
        assert "/api/v1/orders/{order_id}" in dossier_text
        assert "/api/billing/{customerId}" in dossier_text
        assert "query currentAccount" in dossier_text
        assert "Session `user_a`: status=`valid`" in dossier_text
        assert "Object `user_a`: `order.order_id=ord_9981`" in dossier_text
        assert "Auth Flow: Static code auth hint" in dossier_text
    finally:
        store.close()


def test_program_scoped_sessions_and_actor_objects_share_across_siblings_and_isolate_across_programs(
    tmp_path: Path,
) -> None:
    cfg = _mk_cfg(tmp_path)
    store = HuntStore(cfg.db_path, config=cfg)
    try:
        # Program A with two sibling web targets + shared_code_family="shared_fam"
        t_a1 = hq.add_web_target(store, cfg, handle="acme", urls=["https://api.acme.test"])["target"]
        t_a2 = hq.add_web_target(store, cfg, program_id="prg_acme", urls=["https://admin.acme.test"])["target"]
        # Program B with the SAME shared_code_family="shared_fam" — MUST NOT share sessions/objects!
        t_b1 = hq.add_web_target(store, cfg, handle="other", urls=["https://api.other.test"])["target"]
        store.conn.execute("UPDATE programs SET shared_code_family='shared_fam' WHERE program_id IN ('prg_acme', 'prg_other')")
        store.conn.commit()

        # Save session & actor_object on t_a1
        store.save_session(t_a1, "user_a", cookies={"sid": "secret_a"}, headers={"X-Actor": "a"})
        store.save_session(t_a1, "user_b", cookies={"sid": "secret_b"}, headers={"X-Actor": "b"})
        store.insert_actor_object(
            ActorObject(
                obj_id=new_ulid("obj_"),
                target_id=t_a1,
                actor="user_a",
                entity_type="invoice",
                field_name="invoice_id",
                value="inv_100",
                created_at=utc_now_iso(),
            )
        )

        # Sibling t_a2 resolves sessions, counts, status updates, and actor_objects
        s_a2 = store.get_session(t_a2, "user_a")
        assert s_a2 is not None
        assert s_a2["program_id"] == "prg_acme"
        assert s_a2["target_id"] == t_a1
        assert json.loads(s_a2["cookies_json"]) == {"sid": "secret_a"}
        assert {r["actor_profile"] for r in store.list_sessions(t_a2)} == {"user_a", "user_b"}
        assert store.count_target_sessions(t_a2) == 2

        objs_a2 = store.list_actor_objects(t_a2, actor="user_a")
        assert len(objs_a2) == 1
        assert objs_a2[0]["value"] == "inv_100"
        assert objs_a2[0]["program_id"] == "prg_acme"

        # Updating session from sibling t_a2 upserts the single (program_id, actor_profile) row
        store.save_session(t_a2, "user_a", cookies={"sid": "refreshed_by_a2"}, headers={"X-Actor": "a2"})
        assert store.count_target_sessions(t_a1) == 2
        assert json.loads(store.get_session(t_a1, "user_a")["cookies_json"]) == {"sid": "refreshed_by_a2"}

        # Marking status expired on t_a2 propagates to t_a1
        store.set_session_status(t_a2, "user_b", "expired")
        assert store.get_session(t_a1, "user_b")["status"] == "expired"

        # Strict tenant isolation: t_b1 under prg_other NEVER sees prg_acme sessions or objects
        assert store.get_session(t_b1, "user_a") is None
        assert store.list_sessions(t_b1) == []
        assert store.count_target_sessions(t_b1) == 0
        assert store.list_actor_objects(t_b1) == []

        # WebScopeProxy on t_a2 resolves user_a session from prg_acme
        proxy_a2 = WebScopeProxy(store, cfg, t_a2, allow_local_fixture_scope=True)
        hdrs, actor, err = proxy_a2._merge_actor_and_required_headers([("X-HB-Actor", "user_a")])
        assert err is None
        assert actor == "user_a"
        assert "sid=refreshed_by_a2" in hdrs.get("Cookie", "")

        # WebScopeProxy on t_b1 refuses user_a (session_not_set)
        proxy_b1 = WebScopeProxy(store, cfg, t_b1, allow_local_fixture_scope=True)
        _hdrs_b, _actor_b, err_b = proxy_b1._merge_actor_and_required_headers([("X-HB-Actor", "user_a")])
        assert err_b is not None and "session_not_set" in err_b

        # GatewayHandler on t_a2 resolves sessions & actor_objects
        gw = GatewayHandler(store, config=cfg, allow_local_fixture_scope=True)
        prog_a = dict(store.get_program("prg_acme"))
        gw_hdrs, gw_err = gw.assemble_session_headers(prog_a, t_a2, "user_a")
        assert gw_err is None
        assert "sid=refreshed_by_a2" in gw_hdrs.get("Cookie", "")

        run_a2 = {
            "run_id": new_ulid("run_"),
            "target_id": t_a2,
            "role": "web_deep",
        }
        sess_list_res = gw._op_session_list(run_a2, {})
        assert sess_list_res["ok"] is True
        assert {s["actor"] for s in sess_list_res["sessions"]} == {"user_a", "user_b"}

        obj_list_res = gw._op_obj(run_a2, {"action": "list"})
        assert obj_list_res["ok"] is True
        assert [o["value"] for o in obj_list_res["actor_objects"]] == ["inv_100"]
    finally:
        store.close()


@pytest.mark.parametrize("legacy_has_status", [True, False])
def test_in_place_migration_from_target_scoped_sessions_and_actor_objects(tmp_path: Path, legacy_has_status: bool) -> None:
    """The sessions rebuild runs before `_add_columns()` (the facts rebuild needs that order), so a legacy table that
    predates `sessions.status` must still migrate, taking the column default."""
    db_path = tmp_path / "legacy_v8.db"
    raw = sqlite3.connect(str(db_path))
    ddl = """
        CREATE TABLE programs (
            program_id TEXT PRIMARY KEY, platform TEXT NOT NULL, handle TEXT NOT NULL,
            signal_gated INTEGER NOT NULL DEFAULT 0, auto_signup_allowed INTEGER NOT NULL DEFAULT 1,
            max_rps REAL NOT NULL DEFAULT 0.8, shared_code_family TEXT,
            required_headers_json TEXT NOT NULL DEFAULT '{}', scope_json TEXT NOT NULL,
            approved_scope_hash TEXT NOT NULL, approved_by TEXT NOT NULL,
            anti_ai_status TEXT NOT NULL DEFAULT 'unknown', policy_text TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
        );
        CREATE TABLE targets (
            target_id TEXT PRIMARY KEY, program_id TEXT NOT NULL REFERENCES programs(program_id),
            campaign_mode TEXT NOT NULL, freshness_tier TEXT NOT NULL DEFAULT 'normal', ev_score REAL NOT NULL DEFAULT 0.0,
            surface_type TEXT NOT NULL, source_path TEXT NOT NULL, commit_shas_json TEXT NOT NULL DEFAULT '{}',
            shared_folder TEXT NOT NULL, apk_path TEXT, status TEXT NOT NULL DEFAULT 'queued',
            scout_ended_at TEXT, coverage_gaps_json TEXT, updated_at TEXT NOT NULL
        );
        CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(target_id),
            actor_profile TEXT NOT NULL,
            cookies_json TEXT NOT NULL DEFAULT '{}',
            headers_json TEXT NOT NULL DEFAULT '{}',
            jwt_raw TEXT,
            expires_at TEXT,
            status TEXT NOT NULL DEFAULT 'valid',
            updated_at TEXT NOT NULL,
            UNIQUE (target_id, actor_profile)
        );
        CREATE TABLE actor_objects (
            obj_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL REFERENCES targets(target_id),
            actor TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            field_name TEXT NOT NULL,
            value TEXT NOT NULL,
            parent_org_id TEXT,
            read_verify_flow_id TEXT,
            canary_token TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO programs(program_id, platform, handle, scope_json, approved_scope_hash, approved_by, updated_at)
        VALUES ('prg_mig', 'oss', 'mig', '{}', 'h', 'op', '2026-01-01T00:00:00Z');
        INSERT INTO targets(target_id, program_id, campaign_mode, surface_type, source_path, shared_folder, updated_at)
        VALUES
            ('tgt_m1', 'prg_mig', 'bounty_ev', 'web', '', '/tmp/m1', '2026-01-01T00:00:00Z'),
            ('tgt_m2', 'prg_mig', 'bounty_ev', 'web', '', '/tmp/m2', '2026-01-01T00:00:00Z');
        INSERT INTO sessions(session_id, target_id, actor_profile, cookies_json, headers_json, status, updated_at)
        VALUES
            ('s_old', 'tgt_m1', 'user_a', '{"sid":"old"}', '{}', 'valid', '2026-01-01T00:00:00Z'),
            ('s_new', 'tgt_m2', 'user_a', '{"sid":"new"}', '{}', 'valid', '2026-02-01T00:00:00Z');
        INSERT INTO actor_objects(obj_id, target_id, actor, entity_type, field_name, value, created_at)
        VALUES ('obj_1', 'tgt_m1', 'user_a', 'doc', 'doc_id', 'd_42', '2026-01-01T00:00:00Z');
        """
    if not legacy_has_status:
        ddl = (
            ddl.replace("            status TEXT NOT NULL DEFAULT 'valid',\n            updated_at TEXT NOT NULL,\n            UNIQUE (target_id", "            updated_at TEXT NOT NULL,\n            UNIQUE (target_id")
            .replace("cookies_json, headers_json, status, updated_at)", "cookies_json, headers_json, updated_at)")
            .replace("'{}', 'valid', '2026-", "'{}', '2026-")
        )
        assert "status TEXT NOT NULL DEFAULT 'valid',\n            updated_at TEXT NOT NULL,\n            UNIQUE (target_id" not in ddl
    raw.executescript(ddl)
    raw.commit()
    raw.close()

    cfg = _mk_cfg(tmp_path)
    # Pre-v9 DB without user_version=9 fails fast on HuntStore init (no table-rebuild migrations)
    with pytest.raises(RuntimeError, match="incompatible HuntStore schema version"):
        HuntStore(db_path, config=cfg)

    # Fresh v9 HuntStore natively creates program-scoped sessions and actor_objects tables
    fresh_db = tmp_path / "fresh_v9.db"
    store = HuntStore(fresh_db, config=cfg)
    try:
        sess_ddl = store.conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='sessions'").fetchone()[0]
        assert "UNIQUE (program_id, actor_profile)" in sess_ddl
        obj_cols = {r[1] for r in store.conn.execute("PRAGMA table_info(actor_objects)")}
        assert "program_id" in obj_cols
    finally:
        store.close()
