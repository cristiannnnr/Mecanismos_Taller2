# Caso 6 — UDP: reflexión/amplificación (DNS/NTP/SSDP)

## Objetivo y componentes

Mostrar, a escala acotada y solo dentro del lab, el patrón de reflexión: un
origen falsificado = la víctima hace que el reflector envíe respuestas
amplificadas a quien no las pidió.

```mermaid
flowchart LR
  gen["lab-gen (origen falsificado = víctima)"] -->|consulta pequeña| sw(("lab-sw: span"))
  sw --> dns["lab-dns :53 (amplifica)"]
  dns -->|respuesta grande| victima["lab-analyst (víctima)"]
  sw --> cap["captura → detector LAB-06"]
```

## Elaboración paso a paso

1. **Línea base**: resolver que amplifica; consultas legítimas pequeñas.
2. **Evento**: `netlab.tools.udp_reflect` envía consultas con IP de origen
   falsificada = la víctima (otro nodo del lab); el resolver responde amplificado
   a la víctima.
3. **Mitigación**: RRL/ACL en el resolver + filtrado anti-spoofing en el borde.
4. **Verificación**: el detector mide el factor de amplificación y la víctima.

## Anatomía del protocolo

UDP no valida el origen, así que un atacante lo falsifica con la IP de la
víctima. El reflector (DNS/NTP/SSDP) responde a esa IP. Si la respuesta es mucho
mayor que la petición, hay amplificación. La víctima recibe respuestas sin haber
enviado solicitudes.

## Parámetros y umbrales justificados

- **Factor de amplificación** = bytes de respuesta / bytes de petición; alerta si
  ≥ 2 y las respuestas se concentran (≥ 60 %) en una víctima.
- **Víctima y resolver dentro de 192.168.50.0/24** (el `guard` lo exige).

## Comandos y filtros de Wireshark

```
udp && ip.dst == 192.168.50.10        respuestas hacia la víctima
udp.srcport == 53                      respuestas del reflector
```

## Resultados esperados

Factor de amplificación alto y ~100 % de las respuestas dirigidas a la víctima
simulada, que nunca envió esas solicitudes. `caso6_mitigacion/monitor_local.py`
queda como referencia del patrón "sin amplificación" (factor 1,00x).

## Falsos positivos y límites

Una ráfaga legítima de DNSSEC o respuestas grandes solicitadas también son
voluminosas; la clave es la ausencia de solicitud correlacionada desde la víctima
y la concentración de destino. El tamaño por sí solo no basta.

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
y el `guard` limita pps/bytes y verifica el destino. Cumple la guía para
ambientes aislados.
