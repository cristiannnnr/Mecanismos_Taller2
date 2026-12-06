"""Sesión de ejecución de un escenario: directorio de runtime y estado en vivo.

El escenario (que corre dentro del lab) y el panel (que corre fuera) se
comunican por archivos en el directorio de sesión del repo, visible en ambos
lados porque el sistema de archivos se comparte entre los namespaces:

* ``live.jsonl``   — eventos del agente de captura (paquetes).
* ``capture.pcap`` — captura continua.
* ``status.json``  — fase, nota, métricas, alertas y metadatos (lo poll-ea el panel).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import config


@dataclass
class Session:
    case: str
    dir: Path = field(init=False)

    def __post_init__(self) -> None:
        self.dir = config.RUNTIME_DIR / self.case
        self.dir.mkdir(parents=True, exist_ok=True)
        self._status: dict[str, Any] = {
            "case": self.case, "phase": "inicio", "note": "", "phase_index": 0,
            "phase_total": 0, "metrics": {}, "alerts": [], "meta": {},
        }

    @property
    def live_jsonl(self) -> Path:
        return self.dir / "live.jsonl"

    @property
    def pcap(self) -> Path:
        return self.dir / "capture.pcap"

    @property
    def status_path(self) -> Path:
        return self.dir / "status.json"

    def update_status(self, **kw) -> None:
        self._status.update(kw)
        self.status_path.write_text(json.dumps(self._status, ensure_ascii=False), encoding="utf-8")

    def read_status(self) -> dict[str, Any]:
        try:
            return json.loads(self.status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return dict(self._status)

    def reset(self) -> None:
        for p in (self.live_jsonl, self.pcap, self.status_path):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
