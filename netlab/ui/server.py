"""Servidor del panel web (FastAPI + WebSocket), solo en 127.0.0.1:8765.

Sirve una página estática sin recursos externos (sin CDN). El WebSocket envía
lotes a ~10 Hz: snapshot de contadores/alertas/fase/métricas y los paquetes
recientes que cumplen el filtro de cada conexión. La misma instancia la
alimentan la reproducción (Task 5) y, más adelante, el agente de captura.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path

import yaml
from fastapi import FastAPI, WebSocket
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse

from .. import config
from ..core.events import EventBus
from ..core.filters import FilterError, compile_filter
from .state import PanelState

_STATIC = Path(__file__).resolve().parent / "static"
_TICK = 0.1  # 10 Hz


def load_filters(case: str | None) -> dict:
    try:
        data = yaml.safe_load(config.FILTERS_YAML.read_text(encoding="utf-8")) or {}
    except OSError:
        return {}
    return data.get(case, {}) if case else {}


def load_doc(case: str | None) -> str:
    if not case:
        return ""
    for p in sorted(config.DOCS_CASOS.glob(f"{case}_*.md")):
        return p.read_text(encoding="utf-8")
    alt = config.DOCS_CASOS / f"{case}.md"
    if alt.exists():
        return alt.read_text(encoding="utf-8")
    return f"# {case}\n\n_(Documentación del caso pendiente.)_"


def create_app(state: PanelState):
    app = FastAPI(title="netlab panel", docs_url=None, redoc_url=None)

    @app.get("/")
    async def index():
        return FileResponse(_STATIC / "index.html")

    @app.get("/api/state")
    async def api_state():
        return JSONResponse(state.snapshot())

    @app.get("/api/doc/{case}")
    async def api_doc(case: str):
        return PlainTextResponse(load_doc(case))

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        await websocket.accept()
        # Estado por conexión. Para evitar envíos concurrentes sobre el mismo
        # socket, SOLO el bucle emisor escribe; el receptor únicamente actualiza
        # el filtro y deja un acuse pendiente que el emisor adjunta.
        conn = {"cursor": 0, "flt": compile_filter(""), "flt_text": "", "ack": None}

        async def receiver():
            try:
                while True:
                    msg = await websocket.receive_json()
                    if msg.get("type") == "filter":
                        text = msg.get("value", "")
                        try:
                            conn["flt"] = compile_filter(text)
                            conn["flt_text"] = text
                            conn["ack"] = {"type": "filter_ok", "value": text}
                        except FilterError as exc:
                            conn["ack"] = {"type": "filter_err", "error": str(exc)}
            except Exception:  # noqa: BLE001 — desconexión o cierre
                pass

        recv_task = asyncio.create_task(receiver())
        try:
            while True:
                if conn["ack"] is not None:
                    await websocket.send_json(conn["ack"])
                    conn["ack"] = None
                new = state.events_since(conn["cursor"], conn["flt"].matches, limit=250)
                if new:
                    conn["cursor"] = state.seq
                snap = state.snapshot()
                snap.update({"type": "tick", "packets": new, "filter": conn["flt_text"]})
                await websocket.send_json(snap)
                await asyncio.sleep(_TICK)
        except Exception:  # noqa: BLE001
            pass
        finally:
            recv_task.cancel()
            with contextlib.suppress(Exception):
                await recv_task

    return app


def _new_tail_cursor() -> dict:
    """Estado mutable de una posición de lectura (JSONL + status.json)."""
    return {"offset": 0, "buffer": "", "last_status_mtime": 0.0}


def _tail_once(state: PanelState, session, cursor: dict) -> None:
    """Lee lo nuevo de una sesión (``live.jsonl`` + ``status.json``) una vez.

    Factor común de ``_tail_feeder`` y ``_follow_all_feeder``: ambos necesitan
    leer incrementalmente la misma pareja de archivos; solo cambia qué sesión
    siguen y cuándo cambian de una a otra.
    """
    from ..core.events import Event

    fields = Event.__dataclass_fields__
    jsonl = session.live_jsonl
    try:
        if jsonl.exists():
            with open(jsonl, "r", encoding="utf-8") as fh:
                fh.seek(cursor["offset"])
                chunk = fh.read()
                cursor["offset"] = fh.tell()
            cursor["buffer"] += chunk
            while "\n" in cursor["buffer"]:
                line, cursor["buffer"] = cursor["buffer"].split("\n", 1)
                if line.strip():
                    try:
                        d = json.loads(line)
                        state.add_event(Event(**{k: d.get(k) for k in fields if k in d}))
                    except Exception:  # noqa: BLE001
                        pass
    except OSError:
        pass
    try:
        st = session.status_path
        if st.exists() and st.stat().st_mtime != cursor["last_status_mtime"]:
            cursor["last_status_mtime"] = st.stat().st_mtime
            data = json.loads(st.read_text(encoding="utf-8"))
            state.set_phase(data.get("phase", ""), data.get("phase_index", 0),
                            data.get("phase_total", 0), data.get("note", ""))
            if data.get("metrics"):
                state.set_metrics(data["metrics"])
            for a in data.get("alerts", []):
                if a not in state.alerts:
                    state.add_alert(a)
        stats = session.dir / "capture.stats.json"
        if stats.exists():
            s = json.loads(stats.read_text(encoding="utf-8"))
            state.set_capture_stats(seen=s.get("seen", 0), dropped=s.get("dropped", 0))
    except (OSError, json.JSONDecodeError):
        pass


async def _tail_feeder(state: PanelState, case: str) -> None:
    """Tarea de fondo: sigue (``tail -f``) el JSONL del escenario y su status.json.

    Permite que el panel (fuera del lab) muestre en vivo lo que captura el agente
    (dentro del lab), ya que ambos ven el mismo directorio de sesión del repo.
    """
    from ..scenarios.session import Session

    session = Session(case)
    state.set_meta(case=case, title=load_filters(case).get("titulo", case),
                   filters=load_filters(case).get("filtros", []),
                   wireshark=[load_filters(case).get("tcpdump", ""),
                              load_filters(case).get("tshark", "")])
    cursor = _new_tail_cursor()
    while True:
        _tail_once(state, session, cursor)
        await asyncio.sleep(_TICK)


async def _follow_all_feeder(state: PanelState) -> None:
    """Tarea de fondo para ``netlab run all --ui``.

    Sigue el puntero de "caso activo" (``.netlab_run/active_case.txt``) que
    escribe el orquestador antes de lanzar cada escenario. Cuando el puntero
    cambia de caso, reinicia el estado del panel (paquetes, contadores, alertas,
    métricas) para que cada caso del recorrido se vea desde cero, igual que si
    se hubiera abierto el panel justo para ese caso.
    """
    from ..scenarios.session import Session

    active_path = config.RUNTIME_DIR / "active_case.txt"
    current: str | None = None
    session = None
    cursor = _new_tail_cursor()
    state.set_meta(case=None, title="netlab — recorrido completo", filters=[], wireshark=[])
    while True:
        try:
            wanted = active_path.read_text(encoding="utf-8").strip() if active_path.exists() else ""
        except OSError:
            wanted = ""
        if wanted and wanted != current:
            current = wanted
            session = Session(current)
            cursor = _new_tail_cursor()
            state.events.clear()
            state.seq = 0
            state.per_second.clear()
            state.proto_totals.clear()
            state.alerts.clear()
            state.metrics = {}
            state.set_phase("inicio", 0, 0, f"preparando {current}")
            state.set_meta(case=current, title=load_filters(current).get("titulo", current),
                           filters=load_filters(current).get("filtros", []),
                           wireshark=[load_filters(current).get("tcpdump", ""),
                                      load_filters(current).get("tshark", "")])
        if session is not None:
            _tail_once(state, session, cursor)
        await asyncio.sleep(_TICK)


async def _replay_feeder(state: PanelState, target: str, speed: float) -> None:
    """Tarea de fondo: reproduce una PCAP y alimenta el panel y los detectores."""
    from ..core.replay import collect_events, replay_to_bus
    from ..detect import detector_for

    bus = EventBus()
    bus.subscribe(state.add_event)

    det = None
    with contextlib.suppress(Exception):
        det = detector_for(target)
    if det is not None:
        bus.subscribe(det.feed)

    events = collect_events(target)
    state.set_meta(case=target, title=load_filters(target).get("titulo", target),
                   filters=load_filters(target).get("filtros", []),
                   wireshark=[load_filters(target).get("tcpdump", ""),
                              load_filters(target).get("tshark", "")])
    state.set_phase("reproducción", 1, 1, f"{len(events)} paquetes a x{speed:g}")

    await replay_to_bus(bus, events, speed=speed)

    if det is not None:
        det.finalize()
        state.set_metrics(det.metrics())
        for a in det.alerts():
            state.add_alert(a.to_json())
    state.set_phase("completado", 1, 1, "fin de la reproducción")


def main(replay_target: str | None = None, speed: float = 1.0,
         tail_case: str | None = None, scenario_cmd: list[str] | None = None,
         follow_all: bool = False) -> int:
    import subprocess

    import uvicorn

    config.ensure_runtime_dirs()
    state = PanelState()
    app = create_app(state)
    proc_holder: dict[str, subprocess.Popen] = {}

    @app.on_event("startup")
    async def _start():
        if replay_target:
            state.set_meta(case=replay_target)
            asyncio.create_task(_replay_feeder(state, replay_target, speed))
        elif follow_all:
            asyncio.create_task(_follow_all_feeder(state))
        elif tail_case:
            if scenario_cmd:
                proc_holder["p"] = subprocess.Popen(scenario_cmd)
            asyncio.create_task(_tail_feeder(state, tail_case))

    print(f"[netlab] panel en http://{config.UI_HOST}:{config.UI_PORT}  (Ctrl-C para salir)")
    uvicorn.run(app, host=config.UI_HOST, port=config.UI_PORT, log_level="warning")
    p = proc_holder.get("p")
    if p and p.poll() is None:
        p.terminate()
    return 0
