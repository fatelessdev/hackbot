"""Cross-program tenant isolation tests for `var/twins/<program_id>/` sidecars (Turn 68)."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import socket
from pathlib import Path
from typing import Any

from hackbot.core.config import HackbotConfig
from hackbot.core.models import Run
from hackbot.core.store import SCHEMA_VERSION, TWIN_KINDS, HuntStore
from hackbot.core.util import new_ulid, utc_now_iso
from hackbot.gateway.server import GatewayHandler
from hackbot.core.paths import run_sandbox
from hackbot.surfaces.registry import driver_for
from hackbot.surfaces.web import coverage as web_coverage
from hackbot.surfaces.web import crawl as web_crawl
from hackbot.surfaces.web import driver as web_driver
from hackbot.surfaces.web import js_intel as web_js_intel
from hackbot.surfaces.web import ops as web_ops
from hackbot.surfaces.web import pipeline as web_pipeline
from hackbot.surfaces.web import site_repo as web_site_repo
from hackbot.surfaces.web import stage0 as web_stage0
from hackbot.variants.common import run_deterministic_step0
from tests.conftest import make_program, make_target


def _seed_shared_family_programs(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> tuple[str, str, str, str, str]:
    """Create two programs with identical `shared_code_family` and identical `handle` on different platforms."""
    pid_a = "prg_alpha_tenant"
    pid_b = "prg_beta_tenant"
    tid_a = "tgt_alpha_web"
    tid_b = "tgt_beta_web"
    tid_b_code = "tgt_beta_code"

    store.upsert_program(
        dataclasses.replace(
            make_program(
                pid_a,
                platform="yeswehack",
                handle="shared-corp",
                scope_obj={"include": ["https://alpha.example/*"], "exclude": []},
            ),
            shared_code_family="corp-monorepo",
            anti_ai_status="allowed",
        )
    )
    store.upsert_program(
        dataclasses.replace(
            make_program(
                pid_b,
                platform="hackerone",
                handle="shared-corp",
                scope_obj={"include": ["https://beta.example/*"], "exclude": []},
            ),
            shared_code_family="corp-monorepo",
            anti_ai_status="allowed",
        )
    )

    shared_a = tmp_cfg.work_dir / tid_a / "shared"
    shared_b = tmp_cfg.work_dir / tid_b / "shared"
    shared_b_code = tmp_cfg.work_dir / tid_b_code / "shared"
    for d in (shared_a, shared_b, shared_b_code):
        d.mkdir(parents=True, exist_ok=True)

    store.upsert_target(
        make_target(
            tid_a,
            pid_a,
            surface_type="web",
            source_path="https://alpha.example/",
            shared_folder=str(shared_a),
        )
    )
    store.upsert_target(
        make_target(
            tid_b,
            pid_b,
            surface_type="web",
            source_path="https://beta.example/",
            shared_folder=str(shared_b),
        )
    )
    store.upsert_target(
        make_target(
            tid_b_code,
            pid_b,
            surface_type="code",
            source_path=str(tmp_cfg.work_dir / "repo-b"),
            shared_folder=str(shared_b_code),
        )
    )
    return pid_a, pid_b, tid_a, tid_b, tid_b_code


def test_twin_key_sanitizes_program_id_and_ignores_shared_code_family(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid_a, pid_b, _, _, _ = _seed_shared_family_programs(store, tmp_cfg)

    assert SCHEMA_VERSION == 10
    assert TWIN_KINDS == ("routes", "graphql_ops", "flags", "sinks", "hosts", "js_urls")

    # shared_code_family remains descriptive program metadata
    assert store.get_program(pid_a)["shared_code_family"] == "corp-monorepo"
    assert store.get_program(pid_b)["shared_code_family"] == "corp-monorepo"

    # twin_key and twin_key_for_program derive strictly from program_id and never from shared_code_family or handle
    assert store.twin_key(pid_a).startswith(f"{pid_a}-") and store.twin_key(pid_b).startswith(f"{pid_b}-")
    assert store.twin_key(pid_a) != store.twin_key(pid_b)
    assert store.twin_key(pid_a) != "corp-monorepo"
    assert store.twin_key(pid_a) != "shared-corp"
    assert store.twin_key_for_program(store.get_program(pid_a)) == store.twin_key(pid_a)
    assert store.twin_key_for_program(store.get_program(pid_b)) == store.twin_key(pid_b)

    # Path-safety sanitization
    assert store.twin_key("../escape/dir").startswith("_escape_dir-")
    assert store.twin_key("...hidden").startswith("hidden-")
    assert store.twin_key("...").startswith("_-") and store.twin_key("").startswith("_-")
    assert store.twin_key("...") != store.twin_key("")


def test_cross_program_twin_isolation_across_all_nine_consumers(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid_a, pid_b, _tid_a, tid_b, tid_b_code = _seed_shared_family_programs(store, tmp_cfg)

    # Write all six TWIN_KINDS for Program A
    alpha_hosts = ["secret-a.alpha.example", "internal-a.alpha.example"]
    alpha_routes = ["/alpha-only-page", "/api/v1/alpha-secret"]
    alpha_gql = ["mutation AlphaSecretTransfer"]
    alpha_flags = ["alpha_dark_launch_flag"]
    alpha_sinks = ["dangerouslySetInnerHTML@alpha-chunk.js"]
    alpha_js_urls = ["https://secret-a.alpha.example/static/alpha-chunk.js"]

    store.write_twin_sidecar(pid_a, "hosts", alpha_hosts)
    store.write_twin_sidecar(pid_a, "routes", alpha_routes)
    store.write_twin_sidecar(pid_a, "graphql_ops", alpha_gql)
    store.write_twin_sidecar(pid_a, "flags", alpha_flags)
    store.write_twin_sidecar(pid_a, "sinks", alpha_sinks)
    store.write_twin_sidecar(pid_a, "js_urls", alpha_js_urls)

    # Verify files exist strictly under var/twins/<pid_a>/ and NOT under family/handle/pid_b
    assert (tmp_cfg.twins_dir / store.twin_key(pid_a) / "hosts.txt").is_file()
    assert (tmp_cfg.twins_dir / store.twin_key(pid_a) / "js_urls.txt").is_file()
    assert not (tmp_cfg.twins_dir / "corp-monorepo").exists()
    assert not (tmp_cfg.twins_dir / "shared-corp").exists()
    assert not (tmp_cfg.twins_dir / store.twin_key(pid_b)).exists()

    alpha_markers = alpha_hosts + alpha_routes + alpha_gql + alpha_flags + alpha_sinks + alpha_js_urls

    # 1. compile_target_brief
    brief_b = "\n".join(store.compile_target_brief(tid_b))
    assert f"TWIN ({store.twin_key(pid_b)}): routes=0, graphql_ops=0, flags=0, sinks=0, hosts=0, js_urls=0" in brief_b
    for marker in alpha_markers:
        assert marker not in brief_b

    # 2. compile_surface_dossier
    shared_b = Path(str(store.get_target(tid_b)["shared_folder"]))
    dossier_path = web_driver.compile_surface_dossier(store, tid_b, shared_b)
    dossier_text = dossier_path.read_text(encoding="utf-8")
    for marker in alpha_markers:
        assert marker not in dossier_text

    # 3. inventory_web_surface (coverage.py)
    inv_b = web_coverage.inventory_web_surface(store, tid_b)
    for h in alpha_hosts:
        assert h not in inv_b["discovered_hosts"]
    assert "/api/v1/alpha-secret" not in inv_b["discovered_route_groups"]
    assert "/alpha-only-page" not in inv_b["discovered_route_groups"]
    assert inv_b["graphql_ops"] == []

    # 4. recommend_micro_skills (ops.py)
    recs_b = web_ops.recommend_micro_skills(store, tid_b, shared=shared_b)
    rec_names = {r["skill"] for r in recs_b}
    assert "bb-web-graphql" not in rec_names
    assert "bb-web-js-dom" not in rec_names

    # 5. evidence_index (ops.py)
    for col in ("routes", "graphql_ops", "feature_flags", "sinks"):
        idx_res = web_ops.page_evidence_index(store, tid_b, col)
        assert idx_res["ok"] is True
        assert idx_res["total"] == 0
        assert idx_res["items"] == []

    # 6. render_settled_ledger (pipeline.py)
    ledger_path, _ledger_meta = web_pipeline.render_settled_ledger(store, tmp_cfg, tid_b)
    ledger_text = ledger_path.read_text(encoding="utf-8")
    for marker in alpha_markers:
        assert marker not in ledger_text

    # 7. materialize_site_repo (site_repo.py)
    web_site_repo.materialize_site_repo(store, tmp_cfg, tid_b)
    routes_json = json.loads((shared_b / "site-repo" / "api" / "routes.json").read_text(encoding="utf-8"))
    for rt in alpha_routes:
        assert rt not in routes_json["routes"]

    # 8. run_sandbox (core/paths.py)
    sb_b = run_sandbox(tmp_cfg, store, tid_b_code, hunter=True)
    assert "hostsFile" in sb_b
    hosts_text = Path(str(sb_b["hostsFile"])).read_text(encoding="utf-8")
    assert "0.0.0.0 beta.example" in hosts_text
    for h in alpha_hosts:
        assert h not in hosts_text

    # 9. crawl (surfaces/web/crawl.py)
    requested_urls: list[str] = []

    def _fake_http(method: str, url: str, headers: dict[str, str], body: bytes | None, **kwargs: Any) -> dict[str, Any]:
        del method, headers, body, kwargs
        requested_urls.append(url)
        return {
            "status": 200,
            "headers": {"Content-Type": "text/html"},
            "content_type": "text/html",
            "body": "<html><body><a href='/beta-home'>Home</a></body></html>",
            "final_url": url,
        }

    gw = GatewayHandler(
        store,
        config=tmp_cfg,
        http_transport=_fake_http,
        dns_resolver=lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    tok_b = new_ulid("tok_")
    run_b_id = new_ulid("run_")
    now = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_b_id,
            target_id=tid_b,
            role="web_deep",
            harness="acp.daemon-droid",
            model_id="test-model",
            model_family="test",
            script_mode="off",
            last_progress_at=now,
            started_at=now,
            cap_token_hash=hashlib.sha256(tok_b.encode()).hexdigest(),
        )
    )
    run_b = dict(store.get_run(run_b_id))
    crawl_res = web_crawl.crawl_authenticated(
        gw, run_b, {"actor": "user_a", "url": "https://beta.example/", "max_pages": 5, "max_depth": 1}
    )
    assert crawl_res["ok"] is True
    assert "https://beta.example/" in requested_urls
    assert "https://beta.example/beta-home" in requested_urls
    assert all("/alpha-only-page" not in u and "/api/v1/alpha-secret" not in u for u in requested_urls)
    openapi_doc = json.loads((shared_b / "site-repo" / "api" / "openapi-inferred.json").read_text(encoding="utf-8"))
    for rt in alpha_routes:
        assert rt not in openapi_doc.get("paths", {})
    assert "/beta-home" in store.read_twin_sidecar(pid_b, "routes")
    assert "/beta-home" not in store.read_twin_sidecar(pid_a, "routes")


def test_twin_writers_write_strictly_under_program_id(
    store: HuntStore, tmp_cfg: HackbotConfig
) -> None:
    pid_a, pid_b, tid_a, tid_b, _ = _seed_shared_family_programs(store, tmp_cfg)

    # 1. WebSurfaceDriver.prepare writes seed hosts to var/twins/<pid_a>/
    driver_for("web").prepare(tmp_cfg, store, tid_a)
    assert store.read_twin_sidecar(pid_a, "hosts") == ["alpha.example"]
    assert store.read_twin_sidecar(pid_b, "hosts") == []

    # 2. variants.common.run_deterministic_step0 writes seed hosts to var/twins/<pid_b>/
    run_deterministic_step0(store, tmp_cfg, tid_b, variant_name="var-04-solo")
    assert store.read_twin_sidecar(pid_b, "hosts") == ["beta.example"]
    assert "beta.example" not in store.read_twin_sidecar(pid_a, "hosts")

    # 3. stage0.run_stage0 (offline) merges JS-derived routes/sinks into var/twins/<pid_a>/ only
    shared_a = Path(str(store.get_target(tid_a)["shared_folder"]))
    (shared_a / "js").mkdir(parents=True, exist_ok=True)
    (shared_a / "js" / "bundle.js").write_text(
        'fetch("/api/v2/alpha-stage0"); el.innerHTML = x;\n', encoding="utf-8"
    )
    web_stage0.collect_live_stage0(store, tmp_cfg, tid_a, enable_network=False)
    assert "/api/v2/alpha-stage0" in store.read_twin_sidecar(pid_a, "routes")
    assert "/api/v2/alpha-stage0" not in store.read_twin_sidecar(pid_b, "routes")

    # 4. js_intel.extract_js merges routes/graphql_ops into var/twins/<pid_a>/ only
    (shared_a / "js" / "gql.js").write_text(
        'const q = `query AlphaIntelQuery { viewer { id } }`; const u = "/api/v2/alpha-js-intel";\n',
        encoding="utf-8",
    )
    gw = GatewayHandler(store, config=tmp_cfg, http_transport=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    tok_a = new_ulid("tok_")
    run_a_id = new_ulid("run_")
    now_a = utc_now_iso()
    store.insert_run(
        Run(
            run_id=run_a_id,
            target_id=tid_a,
            role="web_deep",
            harness="acp.daemon-droid",
            model_id="test-model",
            model_family="test",
            script_mode="off",
            last_progress_at=now_a,
            started_at=now_a,
            cap_token_hash=hashlib.sha256(tok_a.encode()).hexdigest(),
        )
    )
    run_a = dict(store.get_run(run_a_id))
    js_res = web_js_intel._extract(gw, run_a, {})
    assert js_res["ok"] is True
    assert "query AlphaIntelQuery" in store.read_twin_sidecar(pid_a, "graphql_ops")
    assert "query AlphaIntelQuery" not in store.read_twin_sidecar(pid_b, "graphql_ops")

    # Neither shared_code_family nor handle folder was ever created
    assert not (tmp_cfg.twins_dir / "corp-monorepo").exists()
    assert not (tmp_cfg.twins_dir / "shared-corp").exists()


def test_twin_key_never_collides_after_sanitization() -> None:
    from hackbot.core.store import HuntStore

    keys = {HuntStore.twin_key(p) for p in ("acme/corp", "acme_corp", "acme corp", "acme:corp", ".acme_corp")}
    assert len(keys) == 5
    assert all("/" not in k and not k.startswith(".") for k in keys)
    assert HuntStore.twin_key("acme/corp") == HuntStore.twin_key("acme/corp")
