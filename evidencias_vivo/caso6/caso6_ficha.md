# Ficha de hallazgo — caso6

  Identificador         : CASO-06-VIVO
  Fecha/hora            : 2026-12-08T18:59:28-05:00
  Origen/destino        : reflector 192.168.50.53:53 → víctima None
  Observación           : 0 respuestas UDP/53 (0 B) frente a 0 solicitudes (0 B); factor 0.0x.
  Hipótesis             : Reflexión con origen falsificado = víctima; el reflector amplifica la respuesta.
  Alternativas benignas : Ráfaga legítima de consultas DNSSEC o respuestas grandes solicitadas.
  Validación            : Correlación solicitud/respuesta por cliente; asimetría de bytes; destino concentrado.
  Severidad             : Alta: agota el enlace de la víctima.
  Acción                : RRL y ACL en el resolver; filtrado anti-spoofing (BCP 38/uRPF) en el borde de red.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Solicitudes UDP/53**: 0
- **Respuestas UDP/53**: 0
- **Bytes solicitud**: 0
- **Bytes respuesta**: 0
- **Factor de amplificación**: 0.00x
- **Víctima (más respuestas)**: None (0% de respuestas)
- **Reflectores**: {}
- **Solicitudes NTP/123**: 70
- **Respuestas NTP/123**: 44
- **Bytes solicitud NTP**: 3360
- **Bytes respuesta NTP**: 2112
- **Factor NTP UDP**: 0.63x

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
