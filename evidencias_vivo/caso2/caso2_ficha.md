# Ficha de hallazgo — caso2

  Identificador         : CASO-02-VIVO
  Fecha/hora            : 2026-12-07T08:25:14-05:00
  Origen/destino        : 192.168.50.10 → 192.168.50.53 (UDP/53)
  Observación           : 110 consultas, 89 % TXT, etiqueta media 32 car, entropía 3.98 bits/car.
  Hipótesis             : Exfiltración por túnel DNS en etiquetas Base64.
  Alternativas benignas : Telemetría, antivirus o CDN que usan subdominios dinámicos.
  Validación            : udp.port==53 && dns; longitud y entropía de la primera etiqueta; tasa por cliente.
  Severidad             : Alta: posible salida encubierta de datos.
  Acción                : Forzar el resolver autorizado, registrar consultas y aplicar filtrado DNS; investigar el host.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Consultas DNS**: 110
- **Tasa**: 14.25 q/s = 855 q/min
- **Tipos de registro**: {'1': 12, 'TXT': 98}
- **Proporción TXT**: 89 %
- **Dominio base**: {'lab.internal': 12, 'exfil-test.lab.internal': 98}
- **Longitud etiqueta**: min=3 media=31.6 max=36
- **Entropía etiqueta**: min=-0.00 media=3.98 max=4.37 bits/car
- **Etiquetas distintas**: 35 de 110

## Alertas
- `LAB-02` (alta): Posible túnel DNS: etiqueta media 32 car, entropía 3.98 bits/car, 89 % TXT.  — requiere revisión humana

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
