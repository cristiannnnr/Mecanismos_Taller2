# Ficha de hallazgo — caso1

  Identificador         : CASO-01-VIVO
  Fecha/hora            : 2026-12-06T20:22:02-05:00
  Origen/destino        : 5740 IP 10.0.0.0/16 → 192.168.50.20:80/TCP
  Observación           : 6005 SYN sin ACK en 6.28 s; 3029 SYN/ACK; 6 ACK finales.
  Hipótesis             : Inundación SYN con direcciones de origen falsificadas.
  Alternativas benignas : Pico legítimo de clientes, prueba de carga, reintentos tras un balanceador.
  Validación            : tcp.flags.syn==1 && tcp.flags.ack==0; conteo de orígenes únicos y ventana TCP fija.
  Severidad             : Alta: impacto directo en disponibilidad.
  Acción                : SYN cookies en el servidor y límite de tasa en el gateway; verificar clientes legítimos.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **SYN (sin ACK)**: 6005
- **SYN/ACK**: 3029
- **ACK final**: 6
- **IP origen distintas**: 5740
- **IP con un solo SYN**: 5488 (95.6 %)
- **Relación SYN:SYN/ACK**: 2.0 : 1
- **Tasa media**: 956 SYN/s
- **Ventana TCP**: [8192, 64240]
- **Opciones TCP en SYN**: 100 bytes

## Alertas
- `LAB-01` (alta): Inundación SYN: 6005 SYN desde 5740 orígenes; 3029 SYN/ACK pero solo 6 ACK finales (0.2% de handshakes completos).  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
