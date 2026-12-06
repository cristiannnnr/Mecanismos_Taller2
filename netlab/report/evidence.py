"""Evidencias en vivo: ficha de hallazgo, figuras, resumen y hashes SHA-256.

Cada caso produce un subdirectorio en ``evidencias_vivo/`` con: el PCAP
capturado (con su SHA-256), el JSONL de eventos, una figura de la serie
temporal, un resumen y la ficha de hallazgo (formato sección 7 de la guía) en
Markdown y JSON. ``rebuild_index`` recalcula el índice de hashes de todo
``evidencias_vivo/``.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .. import config


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tool_versions() -> dict[str, str]:
    """Versiones de las herramientas usadas (para la trazabilidad de la ficha)."""
    import platform
    import sys

    vers = {"python": sys.version.split()[0], "so": f"{platform.system()} {platform.release()}"}
    for name, argv in {
        "tcpdump": ["tcpdump", "--version"],
        "ip": ["ip", "-V"],
        "nft": ["nft", "--version"],
        "openssl": ["openssl", "version"],
        "tshark": ["tshark", "--version"],
    }.items():
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            line = (r.stdout or r.stderr).splitlines()[0].strip() if (r.stdout or r.stderr) else ""
            vers[name] = line
        except Exception:  # noqa: BLE001
            vers[name] = "(no disponible)"
    return vers


class Evidence:
    """Acumula y escribe las evidencias de un caso."""

    def __init__(self, case: str):
        self.case = case
        self.dir = config.EVIDENCIAS_VIVO / case
        self.dir.mkdir(parents=True, exist_ok=True)
        self.files: list[Path] = []
        self.started = datetime.now(timezone.utc).astimezone()

    def _track(self, path: Path) -> Path:
        if path not in self.files:
            self.files.append(path)
        return path

    def adopt_pcap(self, src: Path) -> Path | None:
        if not Path(src).exists():
            return None
        dest = self.dir / f"{self.case}_captura.pcap"
        shutil.copy2(src, dest)
        self._track(dest)
        (self.dir / f"{self.case}_captura.pcap.sha256").write_text(
            f"{sha256(dest)}  {dest.name}\n", encoding="utf-8")
        self._track(self.dir / f"{self.case}_captura.pcap.sha256")
        return dest

    def adopt_jsonl(self, src: Path) -> Path | None:
        if not Path(src).exists():
            return None
        dest = self.dir / f"{self.case}_eventos.jsonl"
        shutil.copy2(src, dest)
        return self._track(dest)

    def write_summary(self, text: str) -> Path:
        dest = self.dir / f"{self.case}_resumen.txt"
        dest.write_text(text, encoding="utf-8")
        return self._track(dest)

    def write_finding(self, finding, metrics: dict[str, Any], alerts: list[dict]) -> Path:
        versions = tool_versions()
        payload = {
            "caso": self.case,
            "ficha": finding.to_json() if hasattr(finding, "to_json") else finding,
            "metricas": metrics,
            "alertas": alerts,
            "herramientas": versions,
        }
        jpath = self.dir / f"{self.case}_ficha.json"
        jpath.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self._track(jpath)

        md = [f"# Ficha de hallazgo — {self.case}", ""]
        md.append(finding.render() if hasattr(finding, "render") else str(finding))
        md.append("")
        md.append("## Métricas medidas en vivo")
        md.append("")
        for k, v in metrics.items():
            md.append(f"- **{k}**: {v}")
        md.append("")
        md.append("## Alertas")
        if alerts:
            for a in alerts:
                md.append(f"- `{a.get('rule_id')}` ({a.get('severity')}): {a.get('summary')}"
                          + ("  — requiere revisión humana" if a.get("requires_human_review") else ""))
        else:
            md.append("- (ninguna)")
        md.append("")
        md.append("## Herramientas y versiones")
        for k, v in versions.items():
            md.append(f"- {k}: {v}")
        mpath = self.dir / f"{self.case}_ficha.md"
        mpath.write_text("\n".join(md) + "\n", encoding="utf-8")
        return self._track(mpath)

    def plot_timeline(self, events: list[dict], classifier: Callable[[dict], str] | None = None,
                      title: str = "") -> Path | None:
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
        except Exception:  # noqa: BLE001
            return None
        classify = classifier or (lambda e: e.get("proto", "?"))
        per_sec: dict[int, dict[str, int]] = {}
        cats: set[str] = set()
        for e in events:
            sec = int(e.get("ts", 0))
            cat = classify(e)
            cats.add(cat)
            per_sec.setdefault(sec, {})
            per_sec[sec][cat] = per_sec[sec].get(cat, 0) + 1
        if not per_sec:
            return None
        secs = sorted(per_sec)
        fig, ax = plt.subplots(figsize=(10, 4), facecolor="#0f0f1a")
        ax.set_facecolor("#1a1a2e")
        palette = ["#ef4444", "#f59e0b", "#38bdf8", "#22c55e", "#a78bfa", "#f0abfc"]
        for i, cat in enumerate(sorted(cats)):
            ax.plot(secs, [per_sec[s].get(cat, 0) for s in secs], marker="o", ms=3,
                    lw=1.6, color=palette[i % len(palette)], label=cat)
        ax.set_title(title or f"{self.case} — paquetes por segundo", color="white")
        ax.set_xlabel("segundo", color="#c0c0c0")
        ax.set_ylabel("paquetes/s", color="#c0c0c0")
        ax.tick_params(colors="#a0a0a0")
        ax.grid(color="#2a2a4a", alpha=0.5)
        ax.legend(fontsize=8)
        dest = self.dir / f"{self.case}_timeline.png"
        fig.savefig(dest, dpi=130, bbox_inches="tight", facecolor=fig.get_facecolor())
        plt.close(fig)
        return self._track(dest)

    def finalize(self) -> dict[str, str]:
        hashes = {p.name: sha256(p) for p in self.files if p.exists()}
        rebuild_index()
        return hashes


def rebuild_index() -> Path:
    """Recalcula el índice SHA-256 de todo evidencias_vivo/."""
    root = config.EVIDENCIAS_VIVO
    root.mkdir(exist_ok=True)
    index = root / "00_INDICE_HASHES_VIVO.txt"
    lines = [
        "Índice de hashes SHA-256 — evidencias generadas en vivo por netlab",
        f"Generado: {datetime.now(timezone.utc).astimezone().isoformat(timespec='seconds')}",
        "=" * 92,
        f"{'Archivo':<52} {'Bytes':>12}  SHA-256",
    ]
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != index.name and not p.name.endswith(".sha256"):
            rel = p.relative_to(root)
            lines.append(f"{str(rel):<52} {p.stat().st_size:>12}  {sha256(p)}")
    index.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return index
