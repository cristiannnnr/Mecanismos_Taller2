"""Cliente de la API de la Parte II (sistema de rastreo por consentimiento).

Ejercita el flujo completo con httpx contra el backend local y verifica los
controles de acceso (403 sin token y con rastreo pausado). También se suscribe al
WebSocket de tiempo real (``/ws/live/{phone}``) antes de enviar las ubicaciones y
comprueba que el backend EMPUJA cada una por ese canal. No lee ni imprime el
archivo .env; usa el modo demo (el OTP viene en la respuesta).
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import quote

import httpx

PHONE = "+57 300 123 4567"


def _open_live_socket(base: str):
    """Abre ``/ws/live/{phone}`` como lo haría el panel web.

    El backend NO exige token en este canal (hallazgo de seguridad): la petición de
    actualización de protocolo no lleva cabecera ``Authorization`` y aun así recibe
    ``101 Switching Protocols``. Devuelve el socket o ``None`` si no se pudo abrir.
    """
    from websockets.sync.client import connect

    url = base.replace("http://", "ws://").replace("https://", "wss://")
    try:
        return connect(f"{url}/ws/live/{quote(PHONE, safe='')}", open_timeout=5)
    except Exception:  # noqa: BLE001 — sin WebSocket el resto del flujo debe seguir
        return None


def run(base: str) -> dict:
    steps: list[dict] = []

    def add(name: str, status: int, detail: str = "") -> None:
        steps.append({"paso": name, "status": status, "detalle": detail})

    def step(name: str, resp: httpx.Response, detail: str = "") -> None:
        add(name, resp.status_code, detail)

    ws = None
    token = ""
    try:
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

            # Tiempo real: el panel se suscribe ANTES de que lleguen las ubicaciones.
            ws = _open_live_socket(base)
            add("ws_connect", 101 if ws else 0,
                "Switching Protocols, sin Authorization" if ws else "no se pudo abrir el WebSocket")

            r = c.post("/location/update", headers=auth,
                       json={"latitude": 4.6097, "longitude": -74.0817, "source": "app"})
            step("update_1", r, f"id={r.json().get('id')}")
            r = c.post("/location/update", headers=auth,
                       json={"latitude": 4.615, "longitude": -74.075, "source": "telegram_bot"})
            step("update_2", r, f"id={r.json().get('id')}")

            if ws is not None:
                pushed: list[dict] = []
                for _ in range(2):
                    try:
                        pushed.append(json.loads(ws.recv(timeout=3)))
                    except Exception:  # noqa: BLE001 — TimeoutError o cierre del socket
                        break
                coords = ", ".join(f"({m.get('latitude')},{m.get('longitude')})" for m in pushed)
                add("ws_push", 200 if len(pushed) == 2 else 0,
                    f"{len(pushed)} mensajes JSON empujados por el socket: {coords}")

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
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:  # noqa: BLE001
                pass

    by_name = {s["paso"]: s for s in steps}
    return {
        "steps": steps,
        "resumen": {
            "pasos": len(steps),
            "403_controles_acceso": sum(1 for n in ("current_sin_token", "update_pausado")
                                        if by_name.get(n, {}).get("status") == 403),
            "ws_push_ok": by_name.get("ws_push", {}).get("status") == 200,
            "ok": steps[0]["status"] == 200 and bool(token),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.parte2_client")
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    args = ap.parse_args(argv)
    print(json.dumps(run(args.base), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
