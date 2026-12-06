# Caso 8 — Escaneo de puertos y fingerprinting de servicios

## Objetivo y componentes

Detectar en vivo un barrido SYN contra el servidor, distinguir puertos abiertos
de cerrados y aplicar un bloqueo temporal con revisión humana.

```mermaid
flowchart LR
  gen["lab-gen (escáner)"] -->|SYN 1..N| sw(("lab-sw: span"))
  sw --> web["lab-web (puertos abiertos: 21,22,80,443,3306,8080,8443)"]
  sw --> cap["captura → detector LAB-08"]
```

## Elaboración paso a paso

1. **Línea base**: el servidor expone sus servicios (listeners con banner).
2. **Evento**: `netlab.tools.synscan` barre los puertos en orden ascendente a
   tasa constante.
3. **Mitigación**: `nft` bloquea temporalmente el origen (revisión ⇒ timeout).
4. **Verificación**: un reintento de barrido ya no recibe respuestas.

## Anatomía del protocolo

Un escaneo SYN envía un SYN a cada puerto. El servidor responde **SYN/ACK** en
puertos abiertos y **RST/ACK** en cerrados; el escáner no completa el handshake.
El orden secuencial y el intervalo constante delatan una herramienta automática.

## Parámetros y umbrales justificados

- **≥ 20 puertos únicos por origen en 5 s** ⇒ alerta.
- **Lista blanca de escáner autorizado** con ventana horaria para reducir falsos
  positivos.

## Comandos y filtros de Wireshark

```
tcp.flags.syn == 1 && tcp.flags.ack == 0     SYN de sondeo
tcp.flags.syn == 1 && tcp.flags.ack == 1     puertos abiertos
tcp.flags.reset == 1                          puertos cerrados
```

## Resultados esperados

Un origen contacta muchos puertos de un destino; la mayoría responde RST/ACK y un
puñado SYN/ACK (abiertos). En el PCAP del informe: 65 535 SYN, 7 SYN/ACK
(21,22,80,443,3306,8080,8443) y 65 528 RST/ACK. En vivo se escanea un rango
representativo e incluye esos 7 abiertos.

## Falsos positivos y límites

Escáneres de vulnerabilidades autorizados o monitores de disponibilidad producen
el mismo patrón. La captura no trae banners ni huella de SO: la exposición se
infiere del número de puerto y se confirma con el banner.

## Controles

Reducir superficie, filtrar por necesidad, alertar ante patrones repetidos y
bloqueo temporal con revisión humana (no global ni permanente por defecto).

## Preguntas de análisis

- **¿Limitaciones de atribuir un escaneo a una IP?** La IP puede estar
  falsificada, ser un proxy o un escáner compartido; se confirma por MAC/puerto
  de switch.
- **¿Cómo reducir falsos positivos por monitoreo autorizado?** Inventario de
  escáneres (IP, ventana, responsable) y supresiones por origen, no globales.

## Alcance ético

Barrido solo contra el servidor del lab; `guard` limita la tasa. No se sondean
redes ajenas.
