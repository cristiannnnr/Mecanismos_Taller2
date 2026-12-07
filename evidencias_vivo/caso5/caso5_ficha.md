# Ficha de hallazgo — caso5

  Identificador         : CASO-05-VIVO
  Fecha/hora            : 2026-12-06T17:48:08-05:00
  Origen/destino        : 192.168.50.20 (02:aa:00:00:00:01)
  Observación           : 6 sesiones con handshake y RST; 0 bytes de datos; 0 cierres FIN.
  Hipótesis             : Patrón consistente con timeout de la tabla de estados del gateway (RST tras inactividad, seq válido, un solo emisor, cero datos).
  Alternativas benignas : Confirmar con el log del gateway; no se infiere manipulación.
  Validación            : tcp.flags.reset==1; tiempo handshake→RST, validez de seq y MAC emisora.
  Severidad             : Media: no hay evidencia de inyección.
  Acción                : Validar contra el log del gateway; TLS correcto, segmentación y detección IDS.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Conteo por flags**: {'SYN': 6, 'SYN, ACK': 6, 'ACK': 6, 'RST': 6}
- **Sesiones handshake+RST**: 6
- **Bytes de aplicación**: 0
- **Handshake→RST**: min=3.06s media=3.06s max=3.06s
- **RST con seq válido**: 6 de 6
- **Cierres con FIN**: 0
- **Origen de los RST**: {'192.168.50.20 (02:aa:00:00:00:01)': 6}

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
