# Ficha de hallazgo — caso9

  Identificador         : CASO-09-VIVO
  Fecha/hora            : 2026-12-06T17:48:58-05:00
  Origen/destino        : atacante 192.168.50.100 → activo 192.168.50.20 (varias fuentes)
  Observación           : 3 señales → 1 incidente(s); principal score 76 (Alto).
  Hipótesis             : Reconocimiento seguido de inundación desde un mismo host contra un activo crítico.
  Alternativas benignas : Escáner autorizado no registrado, prueba de carga, reglas ruidosas.
  Validación            : Pipeline: normalizar→deduplicar→enriquecer→agrupar→score; factores guardados.
  Severidad             : Alta en el activo crítico; revisión humana antes de contener.
  Acción                : Escalar a revisión humana; identificar el host por MAC/puerto de switch; nunca bloqueo automático.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Señales brutas**: 3
- **Tras deduplicar**: 3
- **Incidentes**: 1
- **Incidente principal**: 192.168.50.20 · 2 fuentes · score 76 (Alto)
- **Factores del score**: {'severidad_max': '4/5 -> 32', 'criticidad_activo': '4/5 -> 24', 'fuentes': '2/3 -> 20'}
- **Ejemplo informe (sev4,crit4,2 fuentes)**: score 76 (Alto)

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
