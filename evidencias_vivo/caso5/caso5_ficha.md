# Ficha de hallazgo — caso5

  Identificador         : CASO-05-VIVO
  Fecha/hora            : 2026-12-06T02:11:39-05:00
  Origen/destino        : 192.168.50.20 (02:aa:00:00:00:01)
  Observación           : 6 sesiones con handshake y RST; 0 bytes de datos; 6 cierres FIN.
  Hipótesis             : RST heterogéneos: revisar posible inyección o desincronización.
  Alternativas benignas : Reinicio de servicio, firewall o pérdida de conectividad.
  Validación            : tcp.flags.reset==1; tiempo handshake→RST, validez de seq y MAC emisora.
  Severidad             : Media-alta: requiere correlación adicional.
  Acción                : Validar contra el log del gateway; TLS correcto, segmentación y detección IDS.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Conteo por flags**: {'SYN': 6, 'SYN, ACK': 6, 'ACK': 18, 'RST': 6, 'FIN, ACK': 6}
- **Sesiones handshake+RST**: 6
- **Bytes de aplicación**: 0
- **Handshake→RST**: min=3.02s media=3.02s max=3.02s
- **RST con seq válido**: 0 de 6
- **Cierres con FIN**: 6
- **Origen de los RST**: {'192.168.50.20 (02:aa:00:00:00:01)': 6}

## Alertas
- `LAB-05` (media): RST fuera de patrón de timeout; correlacionar con logs antes de concluir MITM.  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
