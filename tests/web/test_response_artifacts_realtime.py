from __future__ import annotations

from hackbot.surfaces.web.ops import extract_response_artifacts

ORDER = "3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f"


def _ids(arts: list[dict[str, str]]) -> set[str]:
    return {a["value"] for a in arts if a["artifact_class"] == "dataflow_id"}


def test_sse_stream_ids_reach_the_provenance_graph() -> None:
    body = f'event: created\ndata: {{"order_id": "{ORDER}"}}\n\ndata: [DONE]\n'
    assert ORDER in _ids(extract_response_artifacts(200, {}, body, "text/event-stream"))


def test_websocket_101_transcript_ids_reach_the_provenance_graph() -> None:
    body = f'{{"type": "ack"}}\n{{"order_id": "{ORDER}"}}\n'
    assert ORDER in _ids(extract_response_artifacts(101, {}, body, ""))


def test_plain_json_response_still_extracts_and_error_statuses_do_not() -> None:
    body = f'{{"order_id": "{ORDER}"}}'
    assert ORDER in _ids(extract_response_artifacts(201, {}, body, "application/json"))
    assert extract_response_artifacts(500, {}, body, "application/json") == []
