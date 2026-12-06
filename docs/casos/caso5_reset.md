# Caso 5 — TCP: resets inesperados e indicios de inyección

## Objetivo y componentes

Reproducir en vivo el patrón de RST por timeout de la tabla de estados de un
gateway y contrastarlo con una inyección contra una sesión activa, mostrando que
la firma difiere.

```mermaid
flowchart LR
  ana["lab-analyst (sesiones inactivas)"] --> sw(("lab-sw: span + sniffer"))
  sw --> web["lab-web :443 (hold)"]
  gw["lab-gw (inyector de RST)"] -->|RST seq válido, MAC gateway| sw
  sw --> cap["captura → detector LAB-05"]
```

## Elaboración paso a paso

1. **Línea base**: el servidor mantiene las sesiones; se levantan el sniffer (en
   el switch, aprende los ISN del servidor) y el inyector (en el gateway).
2. **Evento**: el analista abre sesiones TLS/TCP y las deja inactivas; el gateway
   las corta con un RST de secuencia válida tras el timeout.
3. **Verificación**: el detector mide tiempo handshake→RST, validez de seq, MAC
   emisora y cuenta FIN.
4. **Variante `--variant inject`**: el gateway ataca una sesión con secuencia
   fuera de ventana, para contrastar la firma.

## Anatomía del protocolo

Un RST aborta una conexión. Un gateway transparente que corta un flujo por
inactividad **forja la IP del servidor** en capa 3 (para que el cliente acepte el
RST) pero su **MAC de origen es la del gateway** en capa 2: así queda
identificado. Un RST por timeout llega sin datos pendientes y con secuencia
válida; una inyección suele traer secuencia fuera de ventana sobre una sesión con
datos en curso.

## Parámetros y umbrales justificados

- **Timeout de inactividad** (3 s en quick; ~29 s en el informe).
- **seq = ISN_servidor + 1** (válido) vs `+50000` (fuera de ventana) en la
  variante de inyección.

## Comandos y filtros de Wireshark

```
tcp.flags.reset == 1
ip.src == 192.168.50.1        (RST atribuidos al gateway por capa 2)
```

## Resultados esperados

Todas las sesiones reciben un RST con secuencia válida tras el timeout, **cero
FIN**, un único emisor identificado por la **MAC del gateway** aunque la IP sea la
del servidor. En el informe: 234 RST, 28–30 s, seq válido 234/234, 0 FIN.

## Falsos positivos y límites

Cierres legítimos (FIN), reinicios de servicio, firewall o pérdida de
conectividad generan RST. No se infiere MITM solo por observar RST; confirmarlo
exige el log del gateway.

## Controles

TLS correctamente validado, segmentación, endpoints actualizados y detección IDS;
revisar rutas y dispositivos intermedios.

## Preguntas de análisis

- **¿Qué causas benignas generan RST?** Timeouts de estado, cierres abruptos de
  la aplicación, reinicios, políticas de firewall.
- **¿Qué evidencia reforzaría la hipótesis de manipulación?** Datos en curso al
  llegar el RST, secuencia fuera de ventana, MAC/ruta inesperada y correlación
  con logs.

## Alcance ético

Todo dentro del lab; la inyección de RST solo ocurre entre nodos del laboratorio
bajo el `guard`. Ningún tercero se ve afectado.
