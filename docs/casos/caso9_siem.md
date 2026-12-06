# Caso 9 — Priorización y correlación de alertas con IA y SIEM

## Objetivo y componentes

Correlacionar en vivo las alertas de varios casos contra un mismo activo en un
incidente priorizado, con un pipeline explicable y revisión humana.

```mermaid
flowchart LR
  s1["LAB-08 escaneo"] --> norm["normalizar"]
  s2["LAB-07 ICMP"] --> norm
  s3["firewall"] --> norm
  norm --> dedup["deduplicar"] --> enr["enriquecer (criticidad)"] --> grp["agrupar por activo"] --> score["score explicable"] --> rev["revisión humana"]
```

## Elaboración paso a paso

1. **Reconocimiento**: escaneo de puertos contra `lab-web` (LAB-08).
2. **Inundación**: ICMP grande contra el mismo activo (LAB-07).
3. **Correlación**: se corren ambos detectores sobre la misma captura, se añade
   un evento de firewall y el pipeline agrupa las señales en un incidente.

## Anatomía (del pipeline)

`recolección → normalización → deduplicación (ventana) → enriquecimiento
(criticidad del activo) → agrupación por host → score → revisión humana`. Cada
incidente guarda sus señales y los factores del score.

## Parámetros y umbrales justificados

`score = 40·(sev_max/5) + 30·(criticidad/5) + 30·min(fuentes/3, 1)`.
Niveles: Crítico ≥ 85, Alto 65–84, Medio 40–64, Bajo < 40. Severidad textual →
1–5 (media = 4, alta = 5). Criticidad del activo desde un inventario fijo.

## Comandos y filtros

El pipeline opera sobre las alertas de los detectores (no sobre paquetes). La
fórmula del score es aritmética reproducible.

## Resultados esperados

Un incidente sobre `192.168.50.20` con **2 fuentes** (IDS y firewall), severidad
máxima 4/5 y criticidad 4/5 ⇒ **score 76, nivel Alto**, reproduciendo el ejemplo
INC-2026-0007 del informe (factores 32 + 24 + 20).

## Falsos positivos y límites

Reglas ruidosas, un escáner autorizado o un cambio de configuración pueden
disparar varias fuentes a la vez. Los conteos de volumen del informe son
telemetría didáctica; aquí el score se calcula sobre señales reales del lab.

## Controles

Revisión humana antes de cualquier acción disruptiva; control de acceso a logs;
registro de decisiones con responsable y hora; sin bloqueo automático. Un LLM, de
usarse, solo resume alertas **anonimizadas** y no decide.

## Preguntas de análisis

- **¿Cómo explicar una alerta a un analista?** Hechos primero (qué, entre
  quiénes, cuándo, cuánto se aparta de la base), fuentes que coinciden, factores
  del score y la comprobación que confirma o descarta. Un score sin factores no
  explica.
- **¿Riesgo de automatizar bloqueos por una puntuación?** Bloquear activos
  legítimos, inducir denegación de servicio, que el atacante aprenda el umbral o
  provoque bloqueos falsificando el origen. Por eso: reglas deterministas de alta
  confianza, con reversión.

## Alcance ético

Correlación sobre señales generadas dentro del lab; el "LLM" es una plantilla
determinista (no se envía nada a un servicio externo).
