# Caso 1 — TCP SYN Flood: indisponibilidad y agotamiento de conexiones

## Objetivo y componentes

Ver llenarse la cola de conexiones medio abiertas del servidor bajo una
inundación SYN con orígenes falsificados, y comprobar que las SYN cookies
restauran el servicio a los clientes legítimos.

```mermaid
flowchart LR
  gen["lab-gen"] -->|SYN origen 10.0.x.y| sw(("lab-sw: span"))
  ana["lab-analyst (cliente legítimo)"] --> sw
  sw --> web["lab-web :80 backlog pequeño"]
  sw --> cap["captura → detector LAB-01"]
```

## Elaboración paso a paso

1. **Línea base**: `syncookies=0`, backlog pequeño; un cliente legítimo completa
   el handshake.
2. **Evento (vulnerable)**: `netlab.tools.synflood` envía SYN con orígenes
   10.0.0.0/16 (solo existen dentro del lab). El servidor responde SYN/ACK a
   direcciones que no contestan: la cola `SYN_RECV` se llena y el cliente
   legítimo deja de conectar.
3. **Mitigación**: `syncookies=1`; se repite la misma inundación.
4. **Verificación**: con cookies el cliente legítimo vuelve a conectar.

## Anatomía del protocolo

El handshake TCP reserva estado al recibir un SYN (envía SYN/ACK y espera el
ACK). Miles de SYN sin ACK agotan la cola de medio abiertas. Las SYN cookies
codifican el estado en el número de secuencia del SYN/ACK, de modo que el
servidor no reserva memoria hasta que llega un ACK válido.

## Parámetros y umbrales justificados

- **Orígenes falsificados 10.0.0.0/16**: muchas IP de un solo uso (spoofing).
- **backlog pequeño**: hace visible el llenado de la cola en una demo corta.
- **Umbral del detector**: muchos orígenes + < 20 % de handshakes completos.

## Comandos y filtros de Wireshark

```
tcp.flags.syn == 1 && tcp.flags.ack == 0     SYN de apertura
tcp.flags.syn == 1 && tcp.flags.ack == 1     SYN/ACK del servidor
```
```
ip netns exec lab-web ss -tan state syn-recv | wc -l     cola SYN_RECV
```

## Resultados esperados

Miles de SYN desde cientos/miles de orígenes, SYN/ACK del servidor y casi ningún
ACK final (handshakes incompletos). Sin cookies el cliente legítimo falla; con
cookies conecta. En el PCAP del informe: 3 847 SYN, 42 SYN/ACK, 0 ACK, 3 752 IP.

## Falsos positivos y límites

Un pico legítimo de clientes (flash crowd) o una prueba de carga producen muchos
SYN, pero con alta proporción de handshakes completos. El indicador clave es la
baja completitud, no el volumen por sí solo.

## Controles

SYN cookies en el servidor, límite de tasa por origen en el gateway, y
protección aguas arriba. Validar que la mitigación no bloquee clientes legítimos.

## Preguntas de análisis

- **¿Qué recursos mantiene el servidor durante el handshake?** Una entrada en la
  cola de medio abiertas (memoria y un temporizador de reintento) por cada SYN,
  hasta el ACK o el timeout.
- **¿Qué falsos positivos producen picos legítimos?** Flash crowds y pruebas de
  carga; se distinguen por completar el handshake.

## Alcance ético

Orígenes falsificados solo del rango interno 10.0.0.0/16 dentro del lab aislado;
el `guard` limita tasa y presupuesto. No se ataca ningún sistema real.
