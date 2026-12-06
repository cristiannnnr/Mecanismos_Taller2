# Caso N — Título

> Plantilla de documentación por caso. El panel la renderiza en la pestaña
> «Explicación». Las secciones marcadas son obligatorias (una prueba las
> verifica en la Task 19).

## Objetivo y componentes

Qué demuestra el caso y qué nodos del laboratorio intervienen.

```mermaid
flowchart LR
  a[lab-analyst .10] --> sw((lab-sw)) --> b[lab-web .20]
```

## Elaboración paso a paso

Cómo se construye el escenario: fases (línea base, evento, mitigación,
verificación), servicios que se levantan y generadores que se usan.

## Anatomía del protocolo

El protocolo involucrado a nivel de bytes/campos y por qué el patrón observado
es significativo.

## Parámetros y umbrales justificados

Cada número (tasa, tamaño, ventana, umbral del detector) con su razón.

## Comandos y filtros de Wireshark

Filtros de visualización y comandos `tshark`/`tcpdump` equivalentes.

## Resultados esperados

Las cifras que deberían observarse en vivo y su relación con las PCAP del
informe v2.

## Falsos positivos y límites

Qué explicaciones benignas existen y qué no demuestra la evidencia.

## Controles

Medidas preventivas, detectivas y correctivas.

## Preguntas de análisis

Las preguntas de la guía, respondidas con los datos medidos en vivo.

## Alcance ético

Confirmación de que todo ocurre en el laboratorio aislado, con tráfico benigno
o controlado, sin tocar sistemas reales.
