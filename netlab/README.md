# netlab — laboratorio de evaluación en tiempo real

Convierte los diez casos del Taller 2 (y la Parte II) en demostraciones que
**corren en vivo** dentro de un laboratorio aislado de *network namespaces*, con
tráfico real benigno/controlado, un **visor web propio** y el mismo tráfico
**capturable con Wireshark/tshark/tcpdump**. Cada caso produce evidencias
(PCAP + SHA-256, JSONL, ficha de hallazgo, figura) en `evidencias_vivo/`.

Todo usa solo la biblioteca estándar y lo ya instalado en `.venv` (FastAPI,
uvicorn, websockets, scikit-learn, cryptography, httpx, PyYAML). No modifica la
evidencia ya indexada en `evidencias/` ni la lógica de `parte2/`.

## Modos

| Modo | Cómo | Privilegios |
|---|---|---|
| **rootless** (por defecto) | `unshare -rnm` crea un user+net+mount namespace; el lab vive mientras dura el `netlab run`. | **Sin sudo** |
| **persistente** | `bin/netlab lab up` deja el lab montado con `ip netns`; luego `run --persistent` y los visores `lab wireshark/tcpdump`. | **sudo** (te pide la contraseña) |

El modo rootless funciona sin contraseña y ya permite ver el tráfico en tcpdump,
tshark y Wireshark (ver más abajo). El persistente es para explorar a mano.

## Comandos

Todos funcionan desde cualquier carpeta con el lanzador `bin/netlab` (equivale a
`.venv/bin/python -m netlab`). No existe un comando global `netlab`.

```bash
bin/netlab doctor                                   # diagnóstico: qué falta y cómo arreglarlo
bin/netlab pcap info evidencias/caso1_synflood_lab.pcap
bin/netlab replay caso8 --detect --filter "tcp.flags.syn==1 && tcp.flags.ack==1"
bin/netlab ui --replay caso1                        # panel con una PCAP del informe

# Un caso EN VIVO (rootless): levanta el lab, genera tráfico, captura, detecta, evidencia
bin/netlab run caso7 --quick
bin/netlab run caso7 --ui                           # + panel en http://127.0.0.1:8765
bin/netlab run caso7 --quick --tcpdump --tshark     # + el mismo tráfico en visores externos
bin/netlab run all --ui --quick                     # los 10 casos + Parte II, con panel

# Laboratorio persistente (necesita sudo; te pide la contraseña)
bin/netlab lab up                  # crea los namespaces y el puerto espejo 'span'
bin/netlab lab status              # estado, visores, permisos de Wireshark
bin/netlab run caso7 --persistent  # el caso corre dentro del lab persistente
bin/netlab lab wireshark           # (otra terminal) GUI de Wireshark sobre el espejo
bin/netlab lab tcpdump             # (otra terminal) texto en vivo
bin/netlab lab down                # desmonta todo (también limpia restos de un 'up' fallido)

bin/netlab lab selftest            # prueba del lab sin sudo
```

Objetivos de `run`: `caso1`..`caso10`, `parte2`, `all`.
Opciones: `--ui`, `--wireshark`, `--tshark`, `--tcpdump`, `--persistent`, `--ml`,
`--variant`, `--quick`, `--time-scale`, `--only`.

> `--ml` está aceptada pero todavía no hace nada; el Caso 4 ya corre su análisis ML
> siempre. Variantes con prueba de integración propia: `--variant inject` (caso5: RST
> con secuencia fuera de ventana, 0 de 6 válidos, alerta LAB-05), `--variant tunnel`
> (caso7: entropía ≈ 7,8 bits/byte, «compatible con túnel») y `--variant hardened`
> (caso10: certificado de CA vigente, veredicto APROBADO).

## Visores externos (Wireshark / tshark / tcpdump)

`bin/netlab run casoN --tcpdump --tshark --wireshark` reenvía el PCAP que escribe el
agente (un `flush` por paquete) a la entrada estándar del visor, **sin sudo**. En este
equipo (Wireshark 4.2.2) se midió paridad exacta entre el panel y `tshark` sobre la
captura en vivo.

**Wireshark necesita un permiso que tu usuario quizá no tiene.** En Debian/Ubuntu,
`dumpcap` es `root:wireshark` con modo `0754`; si no estás en el grupo `wireshark`,
la GUI no puede capturar y falla con *«Couldn't run dumpcap in child process:
Permission denied»*, también al leer de una tubería. Arreglo, una sola vez:

```bash
sudo usermod -aG wireshark $USER
# cierra sesión y vuelve a entrar (o, para probar ya en esta terminal: newgrp wireshark)
```

`bin/netlab doctor` y `bin/netlab lab status` detectan esto. Sin el grupo, `--wireshark`
abre el PCAP completo al terminar el caso, y `--tshark`/`--tcpdump` siguen en vivo
(usan `-r -`, que no pasa por `dumpcap`).

Dentro de un namespace, `tcpdump` necesita `-Z root` (no puede bajar privilegios al
usuario `tcpdump`). Los filtros por caso están en `netlab/filters.yaml` (los 28 se
validaron contra `tshark` y `tcpdump` reales).

## Pruebas

```bash
.venv/bin/python -m netlab.tests.run fast   # unitarias (sin namespaces)
.venv/bin/python -m netlab.tests.run lab    # integración rootless (lenta)
.venv/bin/python -m netlab.tests.run all
```

| Conjunto | Requiere | Qué cubre |
|---|---|---|
| `fast` | nada | kit de paquetes, filtros, detectores, panel |
| `lab` | user namespaces (`unshare -rn`) | topología, captura en vivo, los 11 escenarios |

## Seguridad y alcance

- Todo el tráfico vive **solo** en los namespaces `lab-*` sobre 192.168.50.0/24;
  nunca toca el namespace raíz, las NIC físicas (`enp2s0`, `wlp3s0`) ni Docker.
  Sin ruta a Internet.
- `netlab/guard.py` exige ejecutar los generadores dentro del lab, restringe
  origen/destino, limita pps/duración/presupuesto y tiene interruptor de pánico.
- Caso 6 no genera amplificación hacia terceros: la víctima es un nodo del lab.
- No se leen ni imprimen los `.env`; la Parte II corre en modo demo.

## Estructura

```
netlab/
  config.py guard.py doctor.py cli.py
  net/        kit de paquetes (Ethernet/IP/TCP/UDP/ICMP/DNS, PCAP)
  core/       eventos, filtros tipo Wireshark, reproducción
  detect/     detectores LAB-01..LAB-08 (+ reglas)
  ui/         panel web (127.0.0.1:8765)
  lab/        topología de namespaces (rootless + persistente)
  capture/    agente AF_PACKET, puerto espejo, muestreador, puente externo
  services/   listeners, DNS, XMPP/TLS
  tools/      generadores (synflood, synscan, icmp, dns, reflexión), inventario, auditoría TLS, cliente Parte II
  ml/         Caso 4 (características + Isolation Forest / z-score)
  siem/       Caso 9 (correlación y score)
  scenarios/  un escenario por caso + orquestación
  tests/      unittest (fast + lab)
docs/casos/   explicación técnica por caso (se ve en el panel)
```
