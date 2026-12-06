# Ficha de hallazgo — caso7

  Identificador         : CASO-07-VIVO
  Fecha/hora            : 2026-12-06T02:15:47-05:00
  Origen/destino        : ['192.168.50.100'] → ['192.168.50.20'] (ICMP)
  Observación           : 25 Echo Request, 480/min, payload [56, 1472] B, 25 Echo Reply.
  Hipótesis             : Inundación/prueba de carga unidireccional (entropía baja).
  Alternativas benignas : Diagnóstico intensivo, monitorización o MTU discovery.
  Validación            : icmp.type==8 && data.len>100; tasa, tamaño, entropía y periodicidad.
  Severidad             : Media: anomalía de volumen, no necesariamente ataque.
  Acción                : Permitir solo ICMP necesario, límites de tasa proporcionados, monitorizar sin bloquear diagnóstico.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Echo Request (tipo 8)**: 25
- **Echo Reply (tipo 0)**: 25
- **Tasa media**: 338 Echo Request/min (4.4 s de captura)
- **Tasa pico**: 480 Echo Request/min (8/s)
- **Tamaño de payload**: {'56': 7, '1472': 18}
- **Entropía (carga grande)**: media=0.00 bits/byte sobre 18 paquetes
- **Patrón byte=seq%256**: 18 de 18
- **Intervalo entre paquetes**: media=168 ms desv=98 ms
- **Origen → destino**: ['192.168.50.100'] → ['192.168.50.20']

## Alertas
- `LAB-07` (media): Volumen ICMP anómalo: 25 Echo Request, pico 480/min, payload [56, 1472] B. Entropía ~0: inundación/prueba unidireccional, no túnel.  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
