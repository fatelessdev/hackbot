from __future__ import annotations

from pathlib import Path

from hackbot.surfaces.code.route_extract import extract_static_surface


def test_static_route_extraction_never_follows_file_symlinks_out_of_the_target_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text('@app.get("/api/inside")\ndef inside():\n    pass\n', encoding="utf-8")
    host_file = tmp_path / "host-only.py"
    host_file.write_text('@app.get("/api/host-secret")\ndef secret():\n    pass\n', encoding="utf-8")
    (repo / "planted.py").symlink_to(host_file)

    routes = extract_static_surface(repo)["routes"]

    assert "/api/inside" in routes
    assert "/api/host-secret" not in routes
