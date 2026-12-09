# Caso 6 — Reflexión DNS y comprobación NTP segura

## Objetivo y componentes

El flujo DNS del caso ilustra la reflexión dentro del laboratorio. NTP tiene una
demostración independiente de cinco etapas: tráfico normal, un límite local de
tasa y la recuperación del servicio. Todas las consultas son estándar, sin
suplantación ni amplificación.

```mermaid
flowchart LR
  gen["lab-gen (origen falsificado = víctima)"] -->|consulta pequeña| sw(("lab-sw: span"))
  sw --> dns["lab-dns :53 (amplifica)"]
  dns -->|respuesta grande| victima["lab-analyst (víctima)"]
  analyst["lab-analyst"] -->|NTP cliente: baseline + carga acotada| ntp["lab-dns :123 (demo acotada)"]
  ntp -->|respuestas 48 B| analyst
  limiter["nft: límite 5/s"] -.-> ntp
  analyst -->|verificación tras retirar límite| ntp
  sw --> cap["captura → detector LAB-06"]
```

## Elaboración paso a paso

1. **Línea base**: resolver que amplifica; consultas legítimas pequeñas.
2. **Evento**: `netlab.tools.udp_reflect` envía consultas con IP de origen
   falsificada = la víctima (otro nodo del lab); el resolver responde amplificado
   a la víctima.
3. **Mitigación**: RRL/ACL en el resolver + filtrado anti-spoofing en el borde.
4. **NTP línea base**: cinco consultas estándar a 2/s.
5. **NTP carga normal**: veinte consultas estándar a 10/s; el servidor las responde
   todas.
6. **NTP limitación**: se aplica un límite de 5 paquetes/s con ráfaga de 5 en el
   servidor del lab; la sonda envía 40 solicitudes normales a 20/s y acepta las
   pérdidas esperadas por el límite.
7. **NTP recuperación y verificación**: se retira la regla y se confirma que cinco
   consultas vuelven a recibir respuesta. El servidor acepta solo modo cliente
   NTPv3/v4 y todos los datagramas son de 48 B.

## Anatomía del protocolo

En el flujo DNS, UDP no autentica por sí mismo la dirección de origen. El caso
muestra ese riesgo dentro de namespaces aislados. El intercambio NTP añadido es
distinto: usa una solicitud de cliente estándar y una respuesta del mismo tamaño;
el servidor descarta paquetes que no sean solicitudes de hora de 48 B y no
implementa mensajes de control.

## Parámetros y umbrales justificados

- **Factor de amplificación** = bytes de respuesta / bytes de petición; alerta si
  ≥ 2 y las respuestas se concentran (≥ 60 %) en una víctima.
- **Víctima y resolver dentro de 192.168.50.0/24** (el `guard` lo exige).

## Comandos y filtros de Wireshark

Selecciona el tráfico del caso con `--protocol` (por defecto `both`):

```bash
bin/netlab run caso6 --protocol ntp           # todas las fases NTP, sin DNS
bin/netlab run caso6 --quick --protocol dns   # solo el escenario DNS
bin/netlab run caso6 --quick --protocol both  # DNS y NTP
```

La opción `dns` reproduce reflexión solo en namespaces aislados; ejecútala
únicamente con la autorización indicada en el informe. Cada modo regenera las
evidencias del Caso 6. `ntp` siempre recorre sus cinco fases; `--quick` no reduce
la secuencia NTP.

```
udp && ip.dst == 192.168.50.10        respuestas hacia la víctima
udp.srcport == 53                      respuestas del reflector
udp.port == 123                        todas las etapas NTP
udp.port == 123 && udp.srcport==51231  NTP línea base
udp.port == 123 && udp.srcport==51232  NTP carga normal
udp.port == 123 && udp.srcport==51233  NTP bajo límite de tasa
udp.port == 123 && udp.srcport==51234  NTP recuperación
```

## Resultados esperados

El detector conserva el resultado DNS de reflexión. En NTP se capturan 70
solicitudes normales y 44 respuestas: la fase limitada descarta 26 solicitudes.
Baseline, carga y recuperación son intercambios correlacionados de 48 B; en la
fase limitada el servicio responde solo a los paquetes aceptados por nft. El
factor agregado es menor a 1 porque incluye las solicitudes descartadas, no por
amplificación. `caso6_mitigacion/monitor_local.py` sigue siendo una demostración
independiente de UDP local.

## Falsos positivos y límites

Una ráfaga legítima de DNSSEC o respuestas grandes solicitadas también son
voluminosas; la clave es la ausencia de solicitud correlacionada desde la víctima
y la concentración de destino. El tamaño por sí solo no basta. Las fases NTP
son tráfico estándar acotado y no modelan una reflexión NTP.

## Controles

En el servidor: ACL de recursión/caché, RRL, deshabilitar `monitor` en NTP. En el
borde/proveedor: filtrado anti-spoofing (BCP 38/uRPF) y mitigación volumétrica.

## Preguntas de análisis

- **¿Ráfaga legítima vs reflexión?** Se correlacionan solicitud/respuesta por
  cliente, tiempo y puertos; en reflexión la víctima recibe respuestas que no
  pidió.
- **¿Qué controles son del servidor y cuáles del proveedor?** ACL/RRL en el
  servidor; anti-spoofing y capacidad aguas arriba en el proveedor.

## Alcance ético

No se genera amplificación hacia terceros: víctima y reflector son nodos del lab
y el `guard` limita pps/bytes y verifica el destino. NTP genera un máximo de 70
solicitudes normales por recorrido, sin consultas de control ni origen falsificado.
