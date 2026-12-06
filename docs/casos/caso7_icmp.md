# Caso 7 — ICMP atípico: escaneo, payloads y posible túnel

## Objetivo y componentes

Demostrar en vivo una tasa anómala de ICMP y distinguir una **inundación/prueba
de carga** de un **túnel** por la entropía del payload. El host no inventariado
(`lab-gen`) envía Echo Request grandes al servidor (`lab-web`); el puerto espejo
del switch replica el tráfico al agente de captura.

```mermaid
flowchart LR
  gen["lab-gen 192.168.50.100"] -->|ICMP Echo 1472B| sw(("lab-sw: br0 + span"))
  web["lab-web 192.168.50.20"] -->|Echo Reply| sw
  sw -->|span| cap["agente de captura"]
  cap --> det["detector LAB-07"]
```

## Elaboración paso a paso

1. **Línea base**: `ping -c4` de diagnóstico (gen → web), 56 B, ~1/s.
2. **Evento**: `netlab.tools.icmp_gen` envía Echo Request de 1 472 B a 7,5/s
   (≈450/min, la tasa del informe). En modo `flood` el payload es un único byte
   repetido = `seq % 256` (entropía 0). El kernel de `lab-web` responde con Echo
   Reply, así que, a diferencia del PCAP original, aquí sí hay respuestas.
3. **Mitigación**: `nft` limita Echo Request a 5/s en el servidor y conserva los
   tipos 3 (destino inalcanzable) y 11 (tiempo excedido) y el ping lento.
4. **Verificación**: el ping de diagnóstico sigue respondiendo tras la mitigación.

La variante `--variant tunnel` usa payload de alta entropía y tamaño variable
para contrastar la firma de un túnel real.

## Anatomía del protocolo

ICMP Echo (tipo 8) / Reply (tipo 0) llevan `id` y `seq` de 16 bits y un payload
arbitrario. Un ping normal usa 56 B con un patrón fijo; aquí el payload llena la
MTU (1 472 B = 1 500 − 20 IP − 8 ICMP). La **entropía** del payload es la clave:
un túnel transporta datos (entropía alta); una inundación repite un relleno
(entropía ~0).

## Parámetros y umbrales justificados

- **Tasa 7,5/s**: reproduce los ~448/min del informe.
- **1 472 B**: trama IP de 1 500 sin fragmentar.
- **Umbral del detector**: payload grande (≥1 000 B) y pico > 300/min ⇒ alerta.
- **Límite `nft` 5/s**: deja pasar diagnóstico legítimo y corta la ráfaga.

## Comandos y filtros de Wireshark

```
icmp.type == 8                 Echo Request
icmp.type == 0                 Echo Reply
icmp.type == 8 && data.len > 100
```
```
ip netns exec lab-sw tcpdump -Z root -ni span icmp
```

## Resultados esperados

Entropía media ≈ 0 bits/byte sobre los paquetes de 1 472 B, patrón
`byte = seq % 256` en todos ellos, pico ≈ 420–450/min. El detector concluye
**inundación, no túnel**. En el PCAP del informe: 3 375 Echo, 1 472 B, entropía
0, 0 replies (aquí sí hay replies porque el servidor es real).

## Falsos positivos y límites

Diagnóstico intensivo, descubrimiento de MTU o monitorización pueden elevar la
tasa de ICMP. El volumen por sí solo no prueba un ataque; la entropía y el
patrón del payload son los que descartan el túnel.

## Controles

Permitir solo los tipos ICMP necesarios, aplicar límites de tasa proporcionados
y monitorizar sin bloquear el diagnóstico. La mitigación `nft` de este caso es
un ejemplo verificado con un antes/después.

## Preguntas de análisis

- **¿Qué funciones legítimas cumple ICMP?** Diagnóstico (echo), señalización de
  errores (tipos 3, 11) y descubrimiento de MTU. Bloquearlo del todo rompe esas
  funciones; por eso se limita la tasa en vez de prohibirlo.
- **¿Qué impacto tendría bloquearlo completamente?** Se perdería el diagnóstico
  y la señalización de errores (p. ej. PMTUD), degradando la red.

## Alcance ético

Todo ocurre dentro del laboratorio aislado (192.168.50.0/24 en namespaces), con
tráfico benigno y acotado por el `guard` (tasa y presupuesto). No se envía ICMP
a ningún sistema real ni se transporta información sensible.
