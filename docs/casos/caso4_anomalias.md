# Caso 4 — Detección de anomalías con IA/ML en tráfico TCP/IP

## Objetivo y componentes

Extraer, de la captura real del lab, características por ventana temporal y
evaluarlas con una línea base estadística y un Isolation Forest, como herramienta
de **triage** (no de bloqueo).

```mermaid
flowchart LR
  cap["captura del lab"] --> feat["extractor: 7 características / ventana de 1 s"]
  feat --> zb["línea base z-score robusto"]
  feat --> if["Isolation Forest"]
  zb --> rev["revisión humana"]
  if --> rev
```

## Elaboración paso a paso

1. **Línea base**: tráfico benigno (DNS/HTTP/ICMP de baja intensidad).
2. **Ataques**: ráfagas cortas (SYN flood, escaneo, inundación ICMP) que crean
   ventanas anómalas de distintos subtipos.
3. **Evaluación**: se extraen las 7 características por ventana y se entrena sobre
   las ventanas benignas; se puntúan todas.

## Anatomía (de las características)

Las 7 características son las del informe: `syn_ratio`, `dur_seg`, `bytes_pkt`,
`unique_dsts`, `fin_ratio`, `dns_label_len`, `icmp_ratio`. Se agregan por ventana
(no por IP de origen: con orígenes falsificados el agrupamiento por host se
fragmentaría).

## Parámetros y umbrales justificados

- **Ventana 1 s**; entrenamiento sobre ventanas benignas (heurística sin
  etiquetas).
- **z-score robusto** (mediana/MAD, |z| > 3,5) vs **Isolation Forest**
  (`contamination` ≈ 0,2).

## Comandos y filtros

La evaluación corre dentro del escenario; la captura se inspecciona con los
filtros de los casos 1, 7 y 8 (SYN, ICMP, escaneo).

## Resultados esperados

Las ventanas con ráfagas se marcan como anómalas. Se reproduce la relación del
informe: la línea base marca **más** ventanas (más falsos positivos) y el
Isolation Forest **menos**. En el dataset sintético del informe: z-score recall
1,00 con 3,70 % FP; IForest 0,59 % FP pero recall 0,83 en túnel DNS.

## Falsos positivos y límites

Cambios legítimos de carga (respaldos, picos) elevan las características. El score
alto es una señal para investigar, nunca una prueba. El modelo puede derivar.

## Controles

Revisión humana de cada ventana anómala; monitorizar la deriva; proteger los
datos de entrenamiento; no bloquear solo por el score.

## Preguntas de análisis

- **¿Cómo afectan el desbalance y los cambios de carga?** El desbalance sesga el
  umbral; un cambio legítimo de carga puede dispararse como anomalía (de ahí la
  revisión humana).
- **¿Qué métrica es más útil?** En triage importa el recall (no perder ataques)
  equilibrado con una tasa de falsos positivos manejable; se reporta ambos.

## Alcance ético

Datos derivados de la captura del propio lab aislado; el modelo solo prioriza.
Toda acción disruptiva la decide una persona.
