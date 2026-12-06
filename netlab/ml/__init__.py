"""netlab.ml — detección de anomalías (Caso 4) sobre características en vivo.

Extrae, por (host, ventana temporal), las mismas 7 características que
``caso4_ml/anomaly_detector.py`` a partir de los eventos capturados, y las
evalúa con una línea base z-score robusta y un Isolation Forest.
"""
from __future__ import annotations

from .features import FEATURES, extract_windows
from .model import evaluate

__all__ = ["FEATURES", "extract_windows", "evaluate"]
