# Ficha de hallazgo — caso1

  Identificador         : CASO-01-VIVO
  Fecha/hora            : 2026-12-06T02:07:32-05:00
  Origen/destino        : 1582 IP 10.0.0.0/16 → 192.168.50.20:80/TCP
  Observación           : 1605 SYN sin ACK en 5.51 s; 829 SYN/ACK; 6 ACK finales.
  Hipótesis             : Inundación SYN con direcciones de origen falsificadas.
  Alternativas benignas : Pico legítimo de clientes, prueba de carga, reintentos tras un balanceador.
  Validación            : tcp.flags.syn==1 && tcp.flags.ack==0; conteo de orígenes únicos y ventana TCP fija.
  Severidad             : Alta: impacto directo en disponibilidad.
  Acción                : SYN cookies en el servidor y límite de tasa en el gateway; verificar clientes legítimos.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **SYN (sin ACK)**: 1605
- **SYN/ACK**: 829
- **ACK final**: 6
- **IP origen distintas**: 1582
- **IP con un solo SYN**: 1562 (98.7 %)
- **Relación SYN:SYN/ACK**: 1.9 : 1
- **Tasa media**: 291 SYN/s
- **Ventana TCP**: [8192, 64240]
- **Opciones TCP en SYN**: 100 bytes

## Alertas
- `LAB-01` (alta): Inundación SYN: 1605 SYN desde 1582 orígenes; 829 SYN/ACK pero solo 6 ACK finales (0.7% de handshakes completos).  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
