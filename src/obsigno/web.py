"""FastAPI audit API and self-hosted dashboard for obsigno."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

from . import __version__
from .crypto import load_public_key
from .evidence import build_evidence_bundle
from .verify import verify_entries


def _read_entries(path: Path) -> list[dict]:
    if not path.exists() or not path.stat().st_size:
        return []
    import json

    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def create_app(ledger_path: str, public_key_path: str) -> FastAPI:
    ledger = Path(ledger_path)
    public_key = Path(public_key_path)
    app = FastAPI(
        title="obsigno",
        description="Tamper-evident MCP agent activity API",
        version=__version__,
    )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        template = Path(__file__).with_name("static") / "dashboard.html"
        return template.read_text(encoding="utf-8")

    @app.get("/api/health")
    def health() -> dict:
        entries = _read_entries(ledger)
        try:
            result = verify_entries(entries, load_public_key(str(public_key)))
        except (OSError, ValueError):
            return {
                "status": "degraded",
                "entries": len(entries),
                "integrity": "unavailable",
                "checked": 0,
            }
        return {
            "status": "ok" if result.ok else "compromised",
            "entries": len(entries),
            "integrity": "verified" if result.ok else "failed",
            "checked": result.checked,
        }

    @app.get("/api/events")
    def events(
        trace_id: str | None = None,
        server_id: str | None = None,
        decision: str | None = None,
        limit: int = Query(100, ge=1, le=1000),
    ) -> dict:
        rows = reversed(_read_entries(ledger))
        selected = [
            row
            for row in rows
            if (trace_id is None or row.get("trace_id") == trace_id)
            and (server_id is None or row.get("server_id") == server_id)
            and (decision is None or row.get("decision") == decision)
        ][:limit]
        return {"events": selected, "count": len(selected)}

    @app.get("/api/traces")
    def traces(limit: int = Query(100, ge=1, le=1000)) -> dict:
        grouped: dict[str, list[dict]] = defaultdict(list)
        for row in _read_entries(ledger):
            grouped[row.get("trace_id") or f"legacy-seq-{row.get('seq')}"] .append(row)
        result = []
        for trace_id, rows in grouped.items():
            result.append(
                {
                    "trace_id": trace_id,
                    "events": len(rows),
                    "servers": sorted({row.get("server_id") or "legacy" for row in rows}),
                    "actors": sorted({row.get("actor") or "unknown" for row in rows}),
                    "denied": sum(row.get("decision") == "deny" for row in rows),
                    "started_at": rows[0].get("ts"),
                    "latest_at": rows[-1].get("ts"),
                }
            )
        result.sort(key=lambda row: row.get("latest_at") or "", reverse=True)
        return {"traces": result[:limit], "count": min(len(result), limit)}

    @app.get("/api/traces/{trace_id}/evidence")
    def trace_evidence(trace_id: str) -> dict:
        try:
            return build_evidence_bundle(
                _read_entries(ledger),
                public_key.read_text(encoding="utf-8"),
                trace_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/verify")
    def verify() -> dict:
        entries = _read_entries(ledger)
        try:
            result = verify_entries(entries, load_public_key(str(public_key)))
        except (OSError, ValueError) as exc:
            return {"ok": False, "checked": 0, "error": str(exc), "bad_seq": None}
        return {
            "ok": result.ok,
            "checked": result.checked,
            "error": result.error,
            "bad_seq": result.bad_seq,
        }

    return app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Serve the obsigno audit dashboard")
    parser.add_argument("--ledger", default=".obsigno/audit.jsonl")
    parser.add_argument("--private-key", default=".obsigno/private_key.pem")
    parser.add_argument("--public-key", default=".obsigno/public_key.pem")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    from .mcp_proxy import open_ledger

    open_ledger(args.ledger, args.private_key, args.public_key)
    import uvicorn

    uvicorn.run(create_app(args.ledger, args.public_key), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
