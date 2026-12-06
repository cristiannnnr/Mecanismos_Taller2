"""Evaluación de anomalías: línea base z-score robusta vs Isolation Forest.

Entrena sobre las ventanas "benignas" (sin ráfagas) y puntúa todas las ventanas.
Devuelve, por ventana, el score de cada método y marca las anómalas. Es una
herramienta de TRIAGE: toda alerta requiere revisión humana.
"""
from __future__ import annotations

from typing import Any

import numpy as np

from .features import FEATURES


def _matrix(rows: list[dict[str, Any]]) -> np.ndarray:
    return np.array([[r[f] for f in FEATURES] for r in rows], dtype=float)


def _benign_mask(rows: list[dict[str, Any]]) -> np.ndarray:
    """Heurística de ventanas benignas para entrenar sin etiquetas:
    poca actividad, sin ráfaga SYN/ICMP y sin etiquetas DNS largas."""
    mask = []
    for r in rows:
        benign = (r["syn_ratio"] < 0.5 and r["icmp_ratio"] < 0.2
                  and r["dns_label_len"] < 25 and r["unique_dsts"] < 20)
        mask.append(benign)
    return np.array(mask, dtype=bool)


def evaluate(rows: list[dict[str, Any]], contamination: float = 0.2) -> dict[str, Any]:
    if len(rows) < 4:
        return {"ok": False, "reason": "muy pocas ventanas para evaluar", "n": len(rows)}

    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    X = _matrix(rows)
    benign = _benign_mask(rows)
    train = X[benign] if benign.sum() >= 3 else X

    scaler = StandardScaler().fit(train)
    Xs = scaler.transform(X)

    # z-score robusto sobre las ventanas benignas (mediana/MAD)
    med = np.median(scaler.transform(train), axis=0)
    mad = np.median(np.abs(scaler.transform(train) - med), axis=0) * 1.4826
    mad[mad == 0] = 1e-9
    zbase = np.abs((Xs - med) / mad).max(axis=1)

    clf = IsolationForest(n_estimators=200, contamination=min(0.49, max(0.05, contamination)),
                          random_state=42)
    clf.fit(scaler.transform(train))
    if_scores = -clf.score_samples(Xs)
    if_pred = (clf.predict(Xs) == -1)

    per_window = []
    for i, r in enumerate(rows):
        per_window.append({
            "host": r["host"], "window": r["window"], "n": r["n"],
            "z_score": round(min(float(zbase[i]), 999.0), 2),
            "iforest_score": round(float(if_scores[i]), 3),
            "anomalo_iforest": bool(if_pred[i]),
            "anomalo_zscore": bool(zbase[i] > 3.5),
            "features": {f: round(r[f], 3) for f in FEATURES},
        })
    per_window.sort(key=lambda w: w["iforest_score"], reverse=True)
    n_if = int(if_pred.sum())
    n_z = int((zbase > 3.5).sum())
    return {
        "ok": True, "n_windows": len(rows), "n_benign_train": int(benign.sum()),
        "anomalías_iforest": n_if, "anomalías_zscore": n_z,
        "top": per_window[:8], "features": FEATURES,
    }
