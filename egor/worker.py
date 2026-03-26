"""Егор — аналитик. Принимает события, выполняет taint-анализ, хранит результаты."""
import json
import os
from typing import Any

from fastapi import FastAPI, BackgroundTasks, HTTPException
from pydantic import BaseModel

from analyzer.taint import TaintEngine
from analyzer.graphs import (build_process_graph, build_call_graph,
                              build_network_summary, build_syscall_summary)
from analyzer.report import generate_json_report, generate_pdf_report

app = FastAPI(title="Егор — аналитик", version="0.2.0")

REPORTS_DIR = os.environ.get("REPORTS_DIR", "/reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

_results: dict[str, dict] = {}


class AnalyzeRequest(BaseModel):
    session_id:  str
    events:      list[dict[str, Any]]
    taint_files: list[str] = []
    taint_ports: list[int] = []


@app.post("/analyze")
async def analyze(req: AnalyzeRequest, background_tasks: BackgroundTasks):
    background_tasks.add_task(_run_analysis, req)
    return {"accepted": True, "session_id": req.session_id, "events_count": len(req.events)}


@app.get("/results/{session_id}/{result_type}")
async def get_result(session_id: str, result_type: str):
    if session_id not in _results:
        raise HTTPException(status_code=404, detail="Results not ready")
    if result_type not in _results[session_id]:
        raise HTTPException(status_code=404, detail=f"Result type '{result_type}' not found")
    return _results[session_id][result_type]


@app.get("/results/{session_id}")
async def get_all_results(session_id: str):
    if session_id not in _results:
        raise HTTPException(status_code=404, detail="Results not ready")
    return _results[session_id]


@app.get("/results/{session_id}/report/pdf")
async def get_pdf(session_id: str):
    from fastapi.responses import FileResponse
    pdf_path = os.path.join(REPORTS_DIR, f"{session_id}.pdf")
    if not os.path.exists(pdf_path):
        raise HTTPException(status_code=404, detail="PDF not ready")
    return FileResponse(pdf_path, media_type="application/pdf",
                        filename=f"rst_report_{session_id[:8]}.pdf")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "egor"}


def _run_analysis(req: AnalyzeRequest):
    events = req.events
    session_id = req.session_id

    engine = TaintEngine(req.taint_files, req.taint_ports)
    engine.process(events)
    attack_surface = engine.get_attack_surface()
    tainted_pids = set(p["pid"] for p in attack_surface)

    results = {
        "attack_surface":  attack_surface,
        "process_graph":   build_process_graph(events),
        "call_graph":      build_call_graph(events, tainted_pids),
        "network_summary": build_network_summary(events),
        "syscall_summary": build_syscall_summary(events),
        "taint_trace":     [e for e in events
                            if e.get("kind") == "syscall" and e.get("pid") in tainted_pids][:500],
    }
    _results[session_id] = results

    json_path = os.path.join(REPORTS_DIR, f"{session_id}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(generate_json_report(session_id, results))

    try:
        generate_pdf_report(session_id, results, os.path.join(REPORTS_DIR, f"{session_id}.pdf"))
    except Exception as e:
        print(f"[egor] PDF generation skipped: {e}")
