# Ficha de hallazgo — caso6

  Identificador         : CASO-06-VIVO
  Fecha/hora            : 2026-12-06T02:08:29-05:00
  Origen/destino        : reflector 192.168.50.53:53 → víctima 192.168.50.10
  Observación           : 45 respuestas UDP/53 (62177 B) frente a 45 solicitudes (3467 B); factor 17.9x.
  Hipótesis             : Reflexión con origen falsificado = víctima; el reflector amplifica la respuesta.
  Alternativas benignas : Ráfaga legítima de consultas DNSSEC o respuestas grandes solicitadas.
  Validación            : Correlación solicitud/respuesta por cliente; asimetría de bytes; destino concentrado.
  Severidad             : Alta: agota el enlace de la víctima.
  Acción                : RRL y ACL en el resolver; filtrado anti-spoofing (BCP 38/uRPF) en el borde de red.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Solicitudes UDP/53**: 45
- **Respuestas UDP/53**: 45
- **Bytes solicitud**: 3467
- **Bytes respuesta**: 62177
- **Factor de amplificación**: 17.93x
- **Víctima (más respuestas)**: 192.168.50.10 (100% de respuestas)
- **Reflectores**: {'192.168.50.53': 45}

## Alertas
- `LAB-06` (alta): Reflexión/amplificación UDP: factor 17.9x, 45 respuestas concentradas en 192.168.50.10 (100%).  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
