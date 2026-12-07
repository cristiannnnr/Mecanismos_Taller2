# Ficha de hallazgo — caso4

  Identificador         : CASO-04-VIVO
  Fecha/hora            : 2026-12-06T17:48:50-05:00
  Origen/destino        : características por host/ventana extraídas de la captura del lab
  Observación           : 12 ventanas; 6 anómalas (IForest), 10 (z-score).
  Hipótesis             : Desviación sostenida de la línea base en ventanas con ráfagas (SYN/escaneo/ICMP).
  Alternativas benignas : Cambios legítimos de carga, respaldos, picos de clientes.
  Validación            : 7 características por host/ventana; z-score robusto (|z|>3,5) e Isolation Forest.
  Severidad             : Media: señal de triage, no prueba de ataque.
  Acción                : Revisión humana de cada ventana anómala; no bloquear solo por el score; vigilar deriva del modelo.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Ventanas (host×1s)**: 12
- **Ventanas benignas (entrenamiento)**: 3
- **Anomalías Isolation Forest**: 6
- **Anomalías línea base z-score**: 10
- **Top anómalas (host/ventana/score)**: ['192.168.50.10 w0 IF=0.563 z=999.0', '192.168.50.100 w9 IF=0.514 z=999.0', '192.168.50.100 w11 IF=0.514 z=999.0', '192.168.50.100 w3 IF=0.492 z=999.0', '192.168.50.10 w5 IF=0.492 z=999.0']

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
