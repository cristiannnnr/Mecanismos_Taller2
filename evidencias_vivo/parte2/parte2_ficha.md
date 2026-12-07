# Ficha de hallazgo — parte2

  Identificador         : PARTE2-VIVO
  Fecha/hora            : 2026-12-06T17:50:48-05:00
  Origen/destino        : cliente httpx → backend FastAPI 127.0.0.1:8000 (loopback)
  Observación           : 13 pasos de API ejercitados; 2 controles 403 verificados; 80 paquetes de la API capturados.
  Hipótesis             : Sistema de rastreo por consentimiento funcionando de extremo a extremo en modo demo.
  Alternativas benignas : N/A (prueba funcional autorizada con número ficticio).
  Validación            : Flujo httpx (register→verify→update→current/stats/history→geofence→toggle); captura en lo.
  Severidad             : Informativa: prototipo; revisión de seguridad pendiente antes de uso real.
  Acción                : Usar solo con números de prueba; endurecer según la revisión de seguridad del informe.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Paquetes de loopback capturados**: 80
- **Paquetes de la API (puerto 8000)**: 80
- **Pasos de la API**: 13
- **Controles de acceso 403**: 2
- **Flujo**: {'register': 'HTTP 200 otp_demo=607887', 'verify': 'HTTP 200 token OK', 'current_sin_token': 'HTTP 403 esperado 403', 'ws_connect': 'HTTP 101 Switching Protocols, sin Authorization', 'update_1': 'HTTP 200 id=1', 'update_2': 'HTTP 200 id=2', 'ws_push': 'HTTP 200 2 mensajes JSON empujados por el socket: (4.6097,-74.0817), (4.615,-74.075)', 'current': 'HTTP 200 lat=4.615 lon=-74.075 src=telegram_bot', 'stats': 'HTTP 200 registros=2 dist_km=0.948', 'history': 'HTTP 200 total=2', 'geofence': 'HTTP 200 Geofence definido: 4.6097,-74.0817 r=500.0m', 'toggle_off': 'HTTP 200 tracking=False', 'update_pausado': 'HTTP 403 esperado 403 (rastreo desactivado)'}

## Alertas
- (ninguna)

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
