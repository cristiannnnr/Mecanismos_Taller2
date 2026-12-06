"""Cliente de la API de la Parte II (sistema de rastreo por consentimiento).

Ejercita el flujo completo con httpx contra el backend local y verifica los
controles de acceso (403 sin token y con rastreo pausado). No lee ni imprime el
archivo .env; usa el modo demo (el OTP viene en la respuesta).
"""
from __future__ import annotations

import argparse
import json
import sys

import httpx

PHONE = "+57 300 123 4567"


def run(base: str) -> dict:
    out: dict = {"steps": []}

    def step(name, resp, extra=""):
        out["steps"].append({"paso": name, "status": resp.status_code, "detalle": extra})

    with httpx.Client(base_url=base, timeout=10) as c:
        r = c.post("/auth/register", json={"phone": PHONE, "consent_accepted": True})
        otp = r.json().get("otp_demo", "")
        step("register", r, f"otp_demo={'(SMS)' if not otp else otp}")

        r = c.post("/auth/verify", json={"phone": PHONE, "otp": otp})
        token = r.json().get("access_token", "")
        step("verify", r, "token OK" if token else "sin token")
        auth = {"Authorization": f"Bearer {token}"}

        r = c.get(f"/location/current/{PHONE}")  # sin token
        step("current_sin_token", r, "esperado 403")

        r = c.post("/location/update", headers=auth,
                   json={"latitude": 4.6097, "longitude": -74.0817, "source": "app"})
        step("update_1", r, f"id={r.json().get('id')}")
        r = c.post("/location/update", headers=auth,
                   json={"latitude": 4.615, "longitude": -74.075, "source": "telegram_bot"})
        step("update_2", r, f"id={r.json().get('id')}")

        r = c.get(f"/location/current/{PHONE}", headers=auth)
        j = r.json()
        step("current", r, f"lat={j.get('latitude')} lon={j.get('longitude')} src={j.get('source')}")

        r = c.get(f"/location/stats/{PHONE}", headers=auth)
        j = r.json()
        step("stats", r, f"registros={j.get('total_records')} dist_km={j.get('distance_km')}")

        r = c.get(f"/location/history/{PHONE}", headers=auth)
        step("history", r, f"total={r.json().get('total')}")

        r = c.post("/geofence/set", headers=auth,
                   params={"lat": 4.6097, "lon": -74.0817, "radius_meters": 500})
        step("geofence", r, r.json().get("message", ""))

        r = c.patch("/auth/toggle-tracking", headers=auth, params={"enabled": False})
        step("toggle_off", r, f"tracking={r.json().get('tracking_enabled')}")

        r = c.post("/location/update", headers=auth,
                   json={"latitude": 4.62, "longitude": -74.08, "source": "app"})
        step("update_pausado", r, "esperado 403 (rastreo desactivado)")

    codes = [s["status"] for s in out["steps"]]
    out["resumen"] = {
        "pasos": len(out["steps"]),
        "403_controles_acceso": sum(1 for s in out["steps"]
                                    if s["paso"] in ("current_sin_token", "update_pausado") and s["status"] == 403),
        "ok": codes[0] == 200 and bool(token),
    }
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.parte2_client")
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    args = ap.parse_args(argv)
    print(json.dumps(run(args.base), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
