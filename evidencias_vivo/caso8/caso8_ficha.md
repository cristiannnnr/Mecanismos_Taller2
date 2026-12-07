# Ficha de hallazgo — caso8

  Identificador         : CASO-08-VIVO
  Fecha/hora            : 2026-12-06T17:47:44-05:00
  Origen/destino        : ['192.168.50.100'] → 192.168.50.20 (TCP)
  Observación           : 354 SYN a 304 puertos; 304 RST/ACK; 7 SYN/ACK.
  Hipótesis             : Barrido de puertos con herramienta automática (orden secuencial, intervalo regular).
  Alternativas benignas : Escáner de vulnerabilidades autorizado o monitor de disponibilidad.
  Validación            : tcp.flags.syn==1 && tcp.flags.ack==0; puertos únicos por origen y razón RST/SYN-ACK.
  Severidad             : Media: reconocimiento, sin explotación observada.
  Acción                : Reducir superficie, alertar ante patrones repetidos y bloqueo temporal con revisión humana.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **SYN enviados**: 354
- **Puertos destino distintos**: 304
- **Rango de puertos**: 1-8443
- **Orden**: no secuencial
- **RST/ACK (cerrado)**: 304
- **SYN/ACK (abierto)**: 7
- **Puertos abiertos**: [21, 22, 80, 443, 3306, 8080, 8443]

## Alertas
- `LAB-08` (media): Escaneo de puertos: un origen contactó 304 puertos distintos; 7 abiertos.  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
