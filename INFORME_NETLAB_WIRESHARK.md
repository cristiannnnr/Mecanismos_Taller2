# Guía de ejecución y análisis en Wireshark — Taller 2 (netlab)

**Universidad Distrital Francisco José de Caldas · Ingeniería de Sistemas**
**Guía-Taller No. 2 · Cómo correr cada caso, qué revisar en Wireshark y ficha exacta de cada componente capturado**

Complementa a `INFORME_EJECUCION_PASO_A_PASO.md` (sección «Ejecución en tiempo real») y a
`docs/casos/`. Aquellos explican **qué demuestra** cada caso. Este documento explica **cómo
ejecutarlo y qué se ve, paquete por paquete, en Wireshark**, y lo contrasta con los lineamientos
de la guía-taller *Mecanismos de seguridad para redes IEEE 802.3 con servidores TCP/IP* (docente
Octavio José Salcedo Parra, guía del 26 de octubre de 2026).

**Cómo usarlo.** (1) Prepara Wireshark una vez (§3). (2) Corre el caso (§4 y el apartado
«Ejecutar» de cada caso) o abre la captura que ya está en `evidencias_vivo/`. (3) Compara lo que
ves con la tabla de componentes y con la lista «Qué revisar». (4) Copia el registro de hallazgo
(formato de la sección 7 de la guía) a tu ficha y completa lo que se deja al equipo.

## Contenido

1. [Alcance, lineamientos de la guía y método](#1-alcance-lineamientos-de-la-guía-y-método)
2. [El laboratorio visto desde Wireshark](#2-el-laboratorio-visto-desde-wireshark)
3. [Preparar Wireshark (una sola vez)](#3-preparar-wireshark-una-sola-vez)
4. [Cómo ejecutar los casos](#4-cómo-ejecutar-los-casos)
5. Casos
   - [Caso 1 — TCP SYN Flood](#caso-1--tcp-syn-flood)
   - [Caso 2 — DNS tunneling](#caso-2--dns-tunneling)
   - [Caso 3 — Exposición de servicios](#caso-3--exposición-de-servicios)
   - [Caso 4 — Anomalías IA/ML](#caso-4--anomalías-iaml)
   - [Caso 5 — TCP RST inesperados](#caso-5--tcp-rst-inesperados)
   - [Caso 6 — Reflexión/amplificación UDP](#caso-6--reflexiónamplificación-udp)
   - [Caso 7 — ICMP atípico](#caso-7--icmp-atípico)
   - [Caso 8 — Escaneo de puertos](#caso-8--escaneo-de-puertos)
   - [Caso 9 — Correlación SIEM](#caso-9--correlación-siem)
   - [Caso 10 — XMPP y TLS](#caso-10--xmpp-y-tls)
   - [Parte II — Rastreo por consentimiento](#parte-ii--rastreo-por-consentimiento)
6. [Anexo A — Evidencias analizadas (integridad)](#anexo-a--evidencias-analizadas-integridad)
7. [Anexo B — Qué cambia entre `--quick` y la ejecución completa](#anexo-b--qué-cambia-entre---quick-y-la-ejecución-completa)
8. [Anexo C — Contraste con los PCAP didácticos del informe](#anexo-c--contraste-con-los-pcap-didácticos-del-informe)
9. [Anexo D — Diferencias con la documentación existente y brechas frente a la guía](#anexo-d--diferencias-con-la-documentación-existente-y-brechas-frente-a-la-guía)
10. [Anexo E — Reproducir las mediciones con tshark](#anexo-e--reproducir-las-mediciones-con-tshark)

---

## 1. Alcance, lineamientos de la guía y método

### 1.1 Qué cubre

Los diez casos de la Parte I y el sistema de la Parte II, ejecutados con `netlab` en un
laboratorio de *network namespaces* y observados en Wireshark. Para cada caso: comando, fases
y tiempos, ficha exacta de cada clase de paquete («componente»), lista de verificación,
registro de hallazgo y capturas de pantalla que pide la guía.

### 1.2 Lineamientos de la guía y estado

Contraste punto por punto con el texto de la guía-taller (secciones 1 a 8, Parte II y nota final).

| Guía | Lineamiento | Cómo se cumple aquí | Estado |
|---|---|---|---|
| §1, §4 | Equipos o VM propios, red virtual aislada, sin conexión a producción ni a Internet | Siete *network namespaces* conectados por un puente virtual (`lab-sw`). `bin/netlab lab selftest` midió `internet_unreachable: true`; la única ruta por defecto es el gateway, que no reenvía (`ip_forward=0`). `netlab/guard.py` rechaza destinos fuera de 192.168.50.0/24 | Cumple |
| §1, §4 | Direcciones privadas | 192.168.50.0/24 (nodos) y 10.0.0.0/16 (solo como origen falsificado interno, nunca como nodo) | Cumple |
| §4 | Topología sugerida: analista .10, web .20, DNS .53, XMPP .30, gateway .1 | Idéntica. Se añade 192.168.50.100 (`gen`, «host no inventariado») como origen del tráfico controlado | Cumple, con un nodo adicional |
| §4 | Tráfico benigno o PCAP didácticos; DoS, exfiltración y spoofing solo «controlados» y en «ambientes aislados» | Todo el tráfico queda dentro de los namespaces. Topes de `guard.py`: 2 500 paquetes/s y 120 s por generador, y 2 000 000 de paquetes por ejecución | Cumple, salvo el Caso 6 (§1.3) |
| §6 Caso 6 | «No generar tráfico de amplificación: usar PCAP de entrenamiento o contadores agregados simulados» | El escenario en vivo **sí** genera respuestas DNS amplificadas (≈ 18 por 1) entre dos nodos del laboratorio | **Requiere autorización del docente** |
| §4 | Sincronizar relojes; registrar fecha, hora, IP, puerto, herramienta y versión | Los nodos comparten el reloj del kernel; `timedatectl` informa reloj sincronizado; zona America/Bogota (−05:00). Registro completo en §4.7 | Cumple |
| §4 | Anonimizar datos personales y credenciales | Solo hay credenciales en el Caso 3 (FTP `admin` / `secreto123`) y en la Parte II (JWT, OTP, número +57 300 123 4567), todas de prueba. Inventario en §4.8 | Cumple, con aviso |
| §4 | Copia original de cada evidencia, hash SHA-256 y análisis sobre una copia de trabajo | `netlab` escribe el `.sha256` y un índice, pero no crea copia de trabajo y deja «Integridad: pendiente» en las 11 fichas. Procedimiento en §4.6; hashes en el Anexo A | Cumple, completado aquí |
| §5 | Wireshark, netstat/PowerShell, Visor de eventos, Defender Firewall, Zeek/Suricata, Wazuh, Python y scikit-learn; «herramientas y versiones aprobadas por el docente» | Equipo Linux: Wireshark/TShark 4.2.2, `ss` (equivale a `netstat`), `nft` (equivale al firewall), Python 3.12.7, scikit-learn 1.5.2. Zeek, Suricata y Wazuh no están instalados | Cumple con equivalentes; confirmar con el docente |
| §3 | Diferenciar síntoma, indicador, hipótesis y evidencia confirmada; no confundir anomalía con prueba de ataque | Cada caso separa la situación (síntoma), los indicadores medidos, la hipótesis con sus alternativas benignas, la validación y «Lo que no prueba» | Cumple |
| §7 | Registro mínimo por hallazgo (9 campos) | Cada caso trae su registro con los 9 campos, rellenado con valores medidos | Cumple |
| §8 | Capturas de pantalla legibles, PCAP con SHA-256, reglas de detección justificadas, límites de la evidencia | Cada caso indica qué pantallas tomar, la regla (umbral de `netlab`) y los límites. Las capturas de pantalla las toma el equipo | Parcial: faltan las pantallas |
| Parte II | Registro por número, captura de ubicación, actualización periódica, mapa, geofencing, historial, acceso seguro | El flujo capturado ejercita 5 de los 7 (tabla en la Parte II); no aparecen el mapa ni la actualización periódica | Parcial |
| Nota final | Ética: no vulnerar sistemas reales ni redes sin autorización | Nada sale del equipo, no hay ruta a Internet y ningún tercero participa | Cumple |

### 1.3 Puntos que requieren tu decisión o la del docente

1. **Caso 6 (amplificación).** El procedimiento de la guía dice textualmente «No generar tráfico
   de amplificación: usar PCAP de entrenamiento o contadores agregados simulados». El informe
   principal lo respetó (`INFORME_EJECUCION_PASO_A_PASO.md`: «La guía prohíbe generar tráfico de
   amplificación»; usa `caso6_mitigacion/`). En cambio `netlab run caso6` genera, dentro de los
   namespaces, consultas DNS de 77 B con la IP de la «víctima» (`analyst`) como origen y el
   resolver responde con 1 383 B. Está confinado (víctima y resolver son nodos del laboratorio y
   `guard.py` lo exige), pero contradice la letra del Caso 6. Opciones:
   - Pedir autorización expresa al docente y declararlo como «reflexión a escala de
     laboratorio aislado» en el informe.
   - No ejecutarlo y entregar la evidencia del Caso 6 con lo que ya cumple la guía:
     `.venv/bin/python caso6_mitigacion/verificar_configuracion.py` y
     `.venv/bin/python caso6_mitigacion/monitor_local.py` (no generan reflexión; no se
     ejecutaron para este informe).
   - Atención: `bin/netlab run all` incluye el Caso 6. Usa `--only` para excluirlo.
2. **Procedencia de la evidencia.** El `README.md` declara que «no se generó tráfico de ataque
   contra ningún sistema» y que las capturas son sintéticas. Las capturas de `evidencias_vivo/`
   son tráfico real generado dentro del laboratorio aislado. Decláralo así en el informe para no
   contradecir el alcance ya escrito.
3. **Herramientas.** La guía lista herramientas de Windows. Este laboratorio es Linux: pide al
   docente que apruebe los equivalentes (§5 de la guía) y que acepte la ausencia de Zeek,
   Suricata y Wazuh.
4. **Servidor del Caso 10.** El servidor XMPP es un servicio TLS propio de `netlab`
   (TLS directo en el 5222), no Openfire ni ejabberd (los dos son ejemplos de la guía, no
   obligación). Un servidor XMPP real negocia con `STARTTLS` y su captura difiere (ver «Lo que NO prueba» del Caso 10).
5. **Registro de integridad.** Las fichas de `netlab` dejan «Integridad: pendiente». Usa el
   Anexo A y §4.6 para completarlo.

### 1.4 Método de verificación y límites

- **Qué se midió.** Los 11 objetivos con `--quick` y sin `--quick`, más las variantes
  `caso5 --variant inject`, `caso7 --variant tunnel` y `caso10 --variant hardened`. Todas
  terminaron con código 0 y con todas las aserciones de fase en `OK`. Las capturas se analizaron
  con `tshark` 4.2.2, que usa los mismos disectores que la interfaz gráfica de Wireshark 4.2.2.
- **Dónde.** En una copia temporal del código (sin `.env` ni bases de datos) para no
  sobrescribir `evidencias_vivo/`. Medición del 2026-12-06 sobre el código con huella
  SHA-256 `a685520f82218c1188a46f83584f2ac5e64f350d5a446db35c1ab2269487b5a5`
  (calculada sobre todos los `netlab/**/*.py`; equivale a `HEAD 15b29cd` más los 16 archivos
  de `netlab/` modificados sin confirmar).
- **Cómo se comprobó cada cifra.** Los valores de campo de cada componente (MAC, IP, TTL, ID,
  flags, ventana, tamaños, puertos) se verificaron con filtros **conjuntivos**: si algún valor
  afirmado fuera falso, el filtro devolvería menos paquetes que el total. Después, las 97 filas
  de las tablas «Componentes» de este documento se volvieron a comprobar de forma automática
  (filtro y conteo, en la corrida rápida, en la completa y en las capturas del repositorio): 0
  discrepancias. Las capturas de `evidencias_vivo/` dan los mismos conteos que una corrida nueva
  (de 200 filtros comparados, 197 coinciden; los 3 que difieren son del cierre TCP del Caso 10,
  que varía en cada corrida).
- **Filtros que miran hacia adelante.** `!dns.response_in` y `!icmp.resp_in` dependen de
  paquetes posteriores. La interfaz gráfica los evalúa bien; `tshark` necesita `-2`
  (dos pasadas).
- **Qué no se hizo.** No se abrió la ventana de Wireshark (la sesión de medición no tiene
  pantalla): columnas, nombres, *Decode As* y *I/O Graphs* se describen con las rutas de menú
  de Wireshark 4.2 y sus equivalentes en `tshark -z`, pero no se fotografiaron. Tampoco se
  ejecutó el modo persistente (`lab up`, `run --persistent`), porque `sudo` pide contraseña; se
  documenta según el código y `bin/netlab lab status`.

### 1.5 Convenciones

- **rápido** = con `--quick`; **completo** = sin `--quick`. Las cifras se dan `rápido / completo`.
- `A→B` en «Eth» significa MAC de origen del nodo A y MAC de destino del nodo B (tabla de §2.1).
- **Determinista**: se repite idéntico en cada corrida con este código (generadores con semilla
  fija). **Variable**: cambia en cada corrida y no debe usarse como criterio (marcas de tiempo,
  puertos efímeros y números de secuencia de los clientes del kernel, TSval/TSecr, `ip.id` de
  paquetes del kernel, `icmp.ident` de `ping`).
- Los tiempos son segundos desde el primer paquete (`frame.time_relative`) y varían unas décimas
  entre corridas. Para ubicarte usa los filtros, no el reloj.
- Los filtros usan indistintamente `&&` y `and`, `||` y `or` (son equivalentes en Wireshark). En
  las tablas se evita escribir `||` porque el `|` rompería la columna.

---

## 2. El laboratorio visto desde Wireshark

### 2.1 Nodos: cómo reconocerlos por MAC e IP

La regla de direcciones es `02:aa:00:00:00:<último octeto de la IP en hexadecimal>`. El bit `02`
marca una dirección administrada localmente (*LG bit*), por eso Wireshark no resuelve fabricante.

| Nodo | Namespace | IP | MAC | Interfaz en el nodo | Puerto en el puente | Papel |
|---|---|---|---|---|---|---|
| `gw` | `lab-gw` | 192.168.50.1 | `02:aa:00:00:00:01` | `gw0` | `v-gw` | Gateway; `ip_forward=0` |
| `analyst` | `lab-analyst` | 192.168.50.10 | `02:aa:00:00:00:0a` | `analyst0` | `v-analyst` | Cliente y analista; víctima en el Caso 6 |
| `web` | `lab-web` | 192.168.50.20 | `02:aa:00:00:00:14` | `web0` | `v-web` | Servidor web y de pruebas |
| `xmpp` | `lab-xmpp` | 192.168.50.30 | `02:aa:00:00:00:1e` | `xmpp0` | `v-xmpp` | Servidor TLS en el 5222 |
| `dns` | `lab-dns` | 192.168.50.53 | `02:aa:00:00:00:35` | `dns0` | `v-dns` | Resolver DNS de laboratorio |
| `gen` | `lab-gen` | 192.168.50.100 | `02:aa:00:00:00:64` | `gen0` | `v-gen` | Host no inventariado, origen del tráfico controlado |
| (conmutador) | `lab-sw` | — | — | `br0` y `span` | — | Puente y puerto espejo donde se captura |

El rango **10.0.0.0/16** no pertenece a ningún nodo: son las IP de origen falsificadas de los
casos 1 y 4. Todas las rutas por defecto apuntan al gateway, que no reenvía; nada sale del
laboratorio.

### 2.2 Cómo se captura (y por qué importa al leer)

- Cada puerto del puente replica su **tráfico de entrada** hacia la interfaz `span`
  (`tc ... ingress matchall action mirred egress mirror`). Cada trama se copia **una sola vez**,
  justo al entrar al conmutador y con la MAC del emisor real. No hay duplicados por la captura.
- El agente (`netlab.capture.agent`, socket `AF_PACKET`) escribe un PCAP clásico: encapsulación
  **Ethernet**, marcas de tiempo en **microsegundos**, longitud máxima 65 535, sin nombre de
  interfaz. En Wireshark: *Statistics → Capture File Properties*.
- IPv6 está desactivado en todos los nodos y en el conmutador. En las 11 capturas **solo hay ARP
  e IPv4** (`!ip and !arp` devuelve 0): no hay ND, MLD, DHCP ni mDNS que distraigan.
- Las tramas ARP miden **42 bytes** (sin relleno hasta 60): es normal en interfaces virtuales.
- La Parte II se captura en la interfaz `lo` del propio proceso, no en `span`: MAC
  `00:00:00:00:00:00`, IP 127.0.0.1 y sin ARP. El agente descarta las copias salientes de `lo`
  para que Wireshark no muestre retransmisiones ni ACK duplicados falsos.
- Los checksums de IP, TCP, UDP e ICMP son válidos en todas las capturas. Wireshark los muestra
  como `[validation disabled]` o `[unverified]` porque la validación viene desactivada por
  defecto; con ella activada (§3.6) hay **0 paquetes con checksum incorrecto** en las 11 capturas.

### 2.3 Dos ideas para interpretar cualquier captura

1. **La MAC dice quién emitió; la IP puede mentir.** En los casos 1, 5 y 6 la IP de origen no
   coincide con la MAC del emisor. Añade siempre las columnas de MAC (§3.2).
2. **Los generadores dejan una huella; los clientes reales, otra.** Los paquetes que arma
   `netlab` (SYN falsificados, escaneo, ICMP de 1 472 B, consultas reflejadas) llevan
   `ip.id==0x0000`, DF activo, sin opciones TCP y ventanas fijas (8192 o 1024). Un cliente real
   del kernel (por ejemplo `analyst`) envía SYN de 74 bytes con opciones MSS, SACK, marcas de
   tiempo y escala de ventana, y ventana 64240. El kernel también pone `ip.id==0x0000` en
   algunos paquetes propios con DF (los SYN/ACK), así que el ID solo cuenta junto con el resto.

---

## 3. Preparar Wireshark (una sola vez)

### 3.1 Abrir una captura

```bash
# Captura que dejó netlab (copia de trabajo, ver §4.6)
wireshark -r evidencias_vivo/caso7/caso7_captura.pcap

# Con tiempo relativo y un filtro inicial
wireshark -r evidencias_vivo/caso7/caso7_captura.pcap -t r -Y 'icmp.type==8'

# Caso 10: decodificar TLS en el puerto 5222 (ver 3.4)
wireshark -r evidencias_vivo/caso10/caso10_captura.pcap -d tcp.port==5222,tls

# Sin interfaz gráfica
tshark -r evidencias_vivo/caso7/caso7_captura.pcap -Y 'icmp.type==8'
```

### 3.2 Formato de tiempo y columnas

- *View → Time Display Format → Seconds Since Beginning of Capture* (equivale a `-t r`). Los
  tiempos de este documento están en esa base.
- Columnas recomendadas (*Edit → Preferences → Appearance → Columns*, o clic derecho sobre el
  campo → *Apply as Column*):

| Título | Campo | Para qué sirve |
|---|---|---|
| MAC origen | `eth.src` | Casos 1, 5, 6: quién emitió de verdad |
| MAC destino | `eth.dst` | Caso 1: las respuestas van al gateway |
| TTL | `ip.ttl` | Siempre 64 en el laboratorio |
| IP ID | `ip.id` | `0x0000` en los paquetes de los generadores |
| Ventana | `tcp.window_size_value` | 8192 (casos 1 y 4), 1024 y 2048 (casos 4, 8 y 9) |
| DNS id | `dns.id` | Marcador de fases en los casos 2 y 6 (`dns.id >= 0xf000`) |
| ICMP id | `icmp.ident` | Marcador de fases en el Caso 7 (`0x1337`, `0x1338`) |

### 3.3 Nombres de los nodos (opcional, muy recomendable)

Crea estos archivos en la carpeta de configuración personal de Wireshark (`tshark -G folders`
la muestra como *Personal configuration*; aquí es `~/.config/wireshark/`) y activa *View → Name
Resolution → Resolve Physical Addresses* y *Resolve Network Addresses*.

`~/.config/wireshark/ethers`

```
02:aa:00:00:00:01 lab-gw
02:aa:00:00:00:0a lab-analyst
02:aa:00:00:00:14 lab-web
02:aa:00:00:00:1e lab-xmpp
02:aa:00:00:00:35 lab-dns
02:aa:00:00:00:64 lab-gen
```

`~/.config/wireshark/hosts`

```
192.168.50.1   lab-gw
192.168.50.10  lab-analyst
192.168.50.20  lab-web
192.168.50.30  lab-xmpp
192.168.50.53  lab-dns
192.168.50.100 lab-gen
```

Efecto comprobado con `tshark -N mn`: los paquetes pasan a mostrarse como `lab-analyst →
lab-web`. En el Caso 5 se ve la discrepancia clave: el RST aparece con origen **`lab-web`** (por
su IP) mientras que su MAC resuelve a **`lab-gw`** (campo `eth.src_resolved`).

### 3.4 *Decode As* para el Caso 10 (obligatorio en ese caso)

El puerto 5222 es el de XMPP y Wireshark lo asocia al disector XMPP, no a TLS. Como el servidor
del laboratorio habla **TLS directo**, sin la regla siguiente Wireshark muestra solo `TCP` y el
filtro `tls` devuelve **0 paquetes** (comprobado):

*Analyze → Decode As… → «+» → Field: `TCP port` · Value: `5222` · Current: `TLS` → OK.*

En línea de comandos: `-d tcp.port==5222,tls`. Con la regla, `tls` aparece en 31 de los 73
paquetes de la captura medida.

### 3.5 Preferencias que conviene conocer

- *Protocols → TCP → Relative sequence numbers* (activado): *Info* muestra `Seq=1` en lugar del
  número de 32 bits. Para comparar con el número de secuencia inicial (ISN) usa `tcp.seq_raw` y
  `tcp.ack_raw`.
- *Protocols → TCP → Analyze TCP sequence numbers* (activado): produce las marcas
  `tcp.analysis.*` («TCP Retransmission», «TCP Dup ACK»...). Son **interpretaciones de
  Wireshark**, no campos del paquete; cada caso indica cuáles esperar.

### 3.6 Validar checksums (opcional)

*Edit → Preferences → Protocols → IPv4 / TCP / UDP → «Validate the … checksum if possible»*. Con
la validación activada, las 11 capturas dan 0 paquetes incorrectos:
`ip.checksum.status==0 or tcp.checksum.status==0 or udp.checksum.status==0 or icmp.checksum.status==0`.

### 3.7 Estadísticas de Wireshark que se usan en este documento

| Menú | Para qué |
|---|---|
| *Statistics → Protocol Hierarchy* | Qué protocolos hay y cuántas tramas (Caso 3: FTP, SSH, Telnet, SMTP, HTTP, NBSS) |
| *Statistics → Conversations* (Ethernet, IPv4, TCP, UDP) | Quién habla con quién; conversaciones sin respuesta (0 paquetes de vuelta) |
| *Statistics → Endpoints → IPv4* | Número de orígenes distintos (Caso 1) |
| *Statistics → I/O Graphs* | Forma temporal: ráfagas y fases (intervalo 100 ms o 1 s, un filtro por línea) |
| *Statistics → DNS* | Totales, tipos, longitud de nombre, tiempo petición-respuesta (Caso 2) |
| *Statistics → HTTP → Packet Counter* | Códigos de respuesta (Parte II) |
| *Analyze → Expert Information* | Resumen de las marcas `tcp.analysis.*` y de los RST |
| *Analyze → Follow → TCP Stream* | Contenido en claro (FTP del Caso 3, JSON de la Parte II) |
| *File → Export Specified Packets → Displayed* | Guardar solo los paquetes filtrados («capturas filtradas» de la guía) |

Equivalente sin interfaz para guardar lo filtrado:
`tshark -r captura.pcap -Y '<filtro>' -w trabajo/filtrada.pcap`.

### 3.8 Notas de sintaxis de filtros en Wireshark 4.2

- Los conjuntos llevan **comas**: `tcp.dstport in {21, 23, 8080}`. La forma sin comas da error.
- Literales: hexadecimales `0xf000`, MAC `02:aa:00:00:00:01`, redes `10.0.0.0/16`.
- Un campo puede aparecer varias veces en un paquete y `==` es verdadero si **cualquiera**
  coincide. Los mensajes ICMP de error llevan dentro la cabecera del paquete original, así que
  también coinciden con filtros de IP, UDP y DNS (Caso 6). Añade `and !icmp` para quedarte con
  el tráfico real.
- `tcp.flags==0x002` selecciona **solo SYN**; `tcp.flags.syn==1` incluye también los SYN/ACK.

---

## 4. Cómo ejecutar los casos

### 4.1 Requisitos y diagnóstico

```bash
bin/netlab doctor
```

En este equipo todo está en `OK`: Python y sus módulos, `ip`, `tcpdump`, `ss`, `nft`, `openssl`,
`tshark` y `wireshark`; `unshare -rn` disponible (modo sin `sudo`); `dumpcap` ejecutable por tu
usuario (captura en vivo en la GUI) y pantalla gráfica presente. Dos avisos que no impiden nada:
`sudo` pide contraseña (solo afecta al modo persistente) y ya existen los namespaces
persistentes `lab-*` (el modo sin `sudo` crea y destruye los suyos, en un espacio de nombres
aparte, sin tocarlos).

### 4.2 Tres formas de trabajar

| Modo | Comando | Privilegios | Qué hace |
|---|---|---|---|
| **A. Efímero** (por defecto) | `bin/netlab run casoN [opciones]` | Ninguno (`unshare -rnm`) | Levanta los 7 namespaces, corre el caso, escribe las evidencias y los destruye. El ARP parte de cero en cada corrida |
| **B. Persistente** | `bin/netlab lab up` → `bin/netlab run casoN --persistent` → `bin/netlab lab down` | `sudo` (pide contraseña) | Deja los namespaces montados para explorar a mano y permite `bin/netlab lab wireshark` en otra terminal. Los namespaces sobreviven entre casos, así que las entradas ARP pueden persistir y verse menos tramas ARP que las de este documento (no se verificó) |
| **C. Sin generar tráfico** | `wireshark -r <archivo>` | Ninguno | Abre lo ya capturado (`evidencias_vivo/`) o los PCAP didácticos del informe (`evidencias/`) |

Modo B (documentado según el código; no se ejecutó porque `sudo` pide contraseña):

```bash
bin/netlab lab up                          # crea los namespaces y el puerto espejo `span`
bin/netlab lab status                      # estado, visores y permisos de Wireshark
bin/netlab lab wireshark                   # (otra terminal) GUI sobre `span`: ve TODO el tráfico del laboratorio
bin/netlab run caso7 --persistent --quick  # el caso corre dentro del laboratorio persistente
bin/netlab lab down                        # desmonta todo
```

### 4.3 Opciones de `bin/netlab run`

Objetivos: `caso1` … `caso10`, `parte2` y `all` (orden: caso7, caso3, caso8, caso1, caso5, caso2,
caso6, caso4, caso9, caso10, parte2).

| Opción | Efecto |
|---|---|
| `--quick` | Reduce conteos y limita cada espera a 2 s (diferencias por caso en el Anexo B) |
| `--time-scale F` | Multiplica las esperas y la duración máxima de la captura |
| `--variant V` | `inject` (caso 5), `tunnel` (caso 7), `hardened` (caso 10) |
| `--protocol {dns,ntp,both}` | Solo para `caso6`: ejecutar DNS, NTP o ambos (predeterminado) |
| `--wireshark` | Abre Wireshark con el tráfico del caso, en vivo |
| `--tshark` / `--tcpdump` | El mismo tráfico como texto en la terminal |
| `--ui` | Panel web propio en http://127.0.0.1:8765 |
| `--persistent` | Corre dentro del laboratorio persistente (`sudo`) |
| `--only a,b` | Con `all`, solo esos casos (p. ej. `all --only caso7,caso8 --quick`, verificado) |
| `--ml` | Aceptada, sin efecto: el caso 4 siempre corre su análisis ML |

### 4.4 Ver el tráfico mientras corre

- `--wireshark` ejecuta `wireshark -k -i -` y le entrega por la entrada estándar el PCAP que el
  agente va escribiendo (un `flush` por paquete). Requiere pantalla y que tu usuario pueda
  ejecutar `dumpcap` (grupo `wireshark`: `bin/netlab doctor` lo confirma). Si no, abre el PCAP
  completo al terminar. No se probó la ventana (sesión sin pantalla); la ruta por `tshark` sí.
- `--tshark` y `--tcpdump` escriben en la terminal las mismas tramas. Medido con el Caso 5:
  aparecen las 28 tramas (ARP, 6 sesiones y 6 RST) numeradas desde 1, con tiempo relativo.
- Al terminar el caso, la ventana de Wireshark queda abierta con una captura en un archivo
  temporal sin guardar: guárdala (*File → Save As*) o abre la de `evidencias_vivo/`.
- En este equipo, Qt selecciona el tema GTK3 por `XDG_CURRENT_DESKTOP=ubuntu:GNOME`; ese
  complemento aborta al consultar el esquema `antialiasing`. La configuración de este workspace
  pone `bin/` al principio del `PATH` y limpia las rutas GTK/GIO heredadas de VS Code Snap. El
  lanzador `bin/wireshark` fija `XDG_CURRENT_DESKTOP=KDE` solo para Wireshark. Cierra los
  terminales integrados ya abiertos, crea uno nuevo y ejecuta `wireshark -r <captura>`.

### 4.5 Qué escribe cada ejecución

| Ruta | Contenido |
|---|---|
| `.netlab_run/<caso>/capture.pcap` | PCAP en vivo, con `flush` por paquete (es lo que lee el visor) |
| `.netlab_run/<caso>/live.jsonl`, `status.json`, `capture.stats.json` | Eventos, fase actual y paquetes vistos/perdidos |
| `evidencias_vivo/<caso>/<caso>_captura.pcap` y `.sha256` | **La captura que se analiza en Wireshark** y su hash |
| `evidencias_vivo/<caso>/<caso>_eventos.jsonl` | Un JSON por paquete. `n` = `frame.number` y `ts` = `frame.time_relative` (0 discrepancias en el Caso 5) |
| `evidencias_vivo/<caso>/<caso>_ficha.md` / `.json` | Ficha de hallazgo (formato §7 de la guía), métricas y alertas |
| `evidencias_vivo/<caso>/<caso>_resumen.txt` y `_timeline.png` | Resumen de consola y gráfica de paquetes por segundo |
| `evidencias_vivo/00_INDICE_HASHES_VIVO.txt` | SHA-256 y tamaño de todo `evidencias_vivo/` |

**Atención: cada corrida sobrescribe** `evidencias_vivo/<caso>/` y reescribe el índice de hashes
(Git los mostrará como modificados). Los hashes cambian en cada corrida porque cambian las marcas
de tiempo, los puertos efímeros y los ISN. Copia antes lo que quieras conservar (§4.6).

### 4.6 Custodia de la evidencia (guía §4: copia original, SHA-256, copia de trabajo)

```bash
# 1) Copia original, de solo lectura y fuera del repositorio
mkdir -p ~/evidencias_taller2/2026-12-06
cp -a evidencias_vivo/. ~/evidencias_taller2/2026-12-06/
chmod -R a-w ~/evidencias_taller2/2026-12-06

# 2) Verifica el hash de cada captura contra el .sha256 que dejó netlab (se ejecuta dentro de la carpeta)
(cd ~/evidencias_taller2/2026-12-06/caso5 && sha256sum -c caso5_captura.pcap.sha256)

# 3) Analiza una copia de trabajo, nunca el original
mkdir -p ~/trabajo_taller2 && cp ~/evidencias_taller2/2026-12-06/caso5/caso5_captura.pcap ~/trabajo_taller2/
wireshark -r ~/trabajo_taller2/caso5_captura.pcap
```

Registra en el campo «Integridad» de la ficha: nombre del archivo, tamaño y SHA-256 del
**original**. Las capturas presentes el 2026-12-06 están en el Anexo A.

### 4.7 Registro de ejecución (guía §4: fecha, hora, IP, puerto, herramienta y versión)

| Dato | Valor |
|---|---|
| Corridas que generaron `evidencias_vivo/` | 2026-12-06, 17:47–17:51 (UTC−05:00, America/Bogota) |
| Mediciones de este informe | 2026-12-06, 18:07–20:15 (UTC−05:00) |
| Sincronización | Los 7 namespaces usan el reloj del mismo kernel. `timedatectl`: reloj del sistema sincronizado |
| Equipo | Ubuntu 24.04.4 LTS, kernel 7.0.0-44-generic |
| Captura y análisis | TShark/Wireshark/dumpcap 4.2.2; tcpdump 4.99.4 |
| Red y firewall | iproute2 6.1.0 (`ip`, `ss`, `tc`); nftables 1.0.9 |
| Cifrado y lenguaje | OpenSSL 3.0.13; Python 3.12.7; scikit-learn 1.5.2; numpy 2.1.3 |
| Parte II | FastAPI 0.115.0; uvicorn 0.32.0; httpx 0.27.2; websockets 17.4 |
| Código | `netlab` en `HEAD 15b29cd` + 16 archivos modificados; huella SHA-256 de `netlab/**/*.py`: `a685520f82218c1188a46f83584f2ac5e64f350d5a446db35c1ab2269487b5a5` |
| Red del laboratorio | 192.168.50.0/24 y 10.0.0.0/16 (orígenes falsificados internos). Puertos: en cada caso |

Para repetir la huella del código:
`find netlab -name '*.py' -not -path '*/__pycache__/*' | sort | xargs sha256sum | sha256sum`.

### 4.8 Datos sensibles que hay (o no) en las capturas

Búsqueda de cadenas en claro en las 11 capturas de `evidencias_vivo/`
(`frame contains "<cadena>"`):

| Captura | Qué hay en claro | Nota |
|---|---|---|
| caso3 | `USER admin` y `PASS secreto123`, 5 veces | Credencial ficticia del laboratorio |
| parte2 | Número `+57 300 123 4567`, `otp_demo` en la respuesta de `/auth/register` (1 trama) y 8 cabeceras `Authorization: Bearer …` | Datos de prueba; el backend corre en modo demo (OTP en la respuesta, sin SMS) |
| caso10 | Nada legible: `frame contains "stream:features"` devuelve 0 y hay 14 tramas `tls.app_data` cifradas | Contenido protegido por TLS |
| resto | Ninguna de las cadenas buscadas (`secreto123`, `Bearer`, `otp_demo`, número, `USER`/`PASS`) | — |

La guía exige anonimizar. Si usas un número real, sustitúyelo antes de adjuntar capturas; los de
este laboratorio son ficticios.

### 4.9 Duración medida y dependencias

Tiempo de reloj de `bin/netlab run`, que incluye levantar el laboratorio, capturar, analizar y
escribir evidencias.

| Caso | rápido | completo | Dependencias propias |
|---|---|---|---|
| 1 | 12,0 s | 13,3 s | `ss`, `sysctl` |
| 2 | 15,8 s | 21,0 s | `nft` |
| 3 | 11,5 s | 9,3 s | `nft` |
| 4 | 22,3 s | 19,8 s | scikit-learn, `ping` |
| 5 | 16,1 s | 20,6 s | — (variante `inject`: 16,6 s / 21,5 s) |
| 6 | 12,4 s | 12,8 s | `nft` |
| 7 | 11,2 s | 16,0 s | `nft`, `ping` (variante `tunnel`: 12,6 s) |
| 8 | 8,4 s | 8,5 s | `nft` |
| 9 | 11,2 s | 10,3 s | — |
| 10 | 9,1 s | 8,5 s | `openssl`, `cryptography` (variante `hardened`: 8,7 s) |
| Parte II | 10,7 s | 9,4 s | FastAPI, uvicorn, httpx, websockets |
| **Los 11** | ≈ 2,3 min | ≈ 2,5 min | |

### 4.10 Comprobar el aislamiento antes de ejecutar

```bash
bin/netlab lab selftest
```

Levanta la topología efímera y comprueba conectividad y aislamiento. Resultado medido: los 10
*ping* entre nodos y gateway en `true`, `"internet_unreachable": true` y la última línea
`[lab] selftest OK`. Tarda unos 3 s. Es la evidencia de que se cumple «sin conexión a Internet».

---

## Caso 1 — TCP SYN Flood

**Situación (guía):** un servidor web de laboratorio responde lentamente o deja de aceptar nuevas
conexiones. **Qué hace netlab:** `gen` envía SYN con origen falsificado (10.0.x.y) al puerto 80 de
`web`, primero con `tcp_syncookies=0` y un *backlog* de 8, y luego con `tcp_syncookies=1`.
`analyst` actúa de cliente legítimo.

### Ejecutar

```bash
bin/netlab run caso1 --quick --wireshark          # rápido, Wireshark en vivo
bin/netlab run caso1                              # completo (3 000 SYN por inundación)
wireshark -r evidencias/caso1_synflood_lab.pcap   # PCAP didáctico del informe, sin generar tráfico (Anexo C)
```

Duración medida: 12,0 s (rápido) · 13,3 s (completo). Captura: 2 452 / 9 052 paquetes.

### Fases y tiempos (segundos desde el primer paquete)

| Fase | Qué hace netlab | Rápido | Completo |
|---|---|---|---|
| 1 Línea base | `tcp_syncookies=0`; `analyst` abre un TCP real a :80 (`echo > /dev/tcp/…`) | 0,00 s: handshake, 1 B de datos y cierre (7 paquetes) | igual |
| 2 Evento | 1.ª inundación (semilla 1, 1 500 pps). A los 1,2 s `analyst` intenta conectar (espera 3 s) | 800 SYN en 0,11–0,65 s. SYN del cliente a 1,24 / 2,25 / 3,27 s, sin respuesta | 3 000 SYN en 0,20–2,20 s. Cliente a 1,24 / 2,26 / 3,29 s |
| 3 Mitigación | `tcp_syncookies=1`; 2.ª inundación (semilla 2). A los 1,2 s el cliente reintenta | 800 SYN en 4,39–4,92 s. El cliente conecta a 5,49 s, con la inundación ya terminada | 3 000 SYN en 4,50–6,50 s. El cliente conecta a 5,49 s, **con la inundación activa** |
| 4 Verificación | Sin tráfico nuevo | — | — |

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes (rápido / completo) | Campos exactos |
|---|---|---|---|---|
| C1.1 | ARP | `arp` | 8 / 8 | 42 B, tipo 0x0806. Cuatro preguntas: *Who has .20? Tell .10* (≈ 0,00 s), *Who has .20? Tell .100* y *Who has .1? Tell .20* (≈ 0,11 s, `web` busca al gateway para poder enviar los SYN/ACK), y una sonda unicast *Who has .10? Tell .20* (≈ 5,45 s). Cuatro respuestas |
| C1.2 | SYN falsificado | `ip.src==10.0.0.0/16 && tcp.flags==0x002` | 1 600 / 6 000 | Eth `gen→web` · IP 10.0.{0–255}.{1–254} → 192.168.50.20 · TTL 64 · ID `0x0000` · DF · TCP puerto origen aleatorio (1143–64919 medido) → 80 · SYN `0x002` · ack 0 · ventana **8192** · **sin opciones** (cabecera 20 B) · 54 B. Info: `56561 → 80 [SYN] Seq=0 Win=8192 Len=0`. Dos ráfagas a ≈ 1 500 pps (semillas 1 y 2). Determinista: el primero es 10.0.68.146:56561 con `tcp.seq_raw` 3445702192 |
| C1.3 | SYN/ACK hacia 10.x | `ip.dst==10.0.0.0/16 && tcp.flags==0x012` | 827 / 3 027 | Eth `web→gw` (`02:aa:00:00:00:01`, no hacia `gen`: 10.0.0.0/16 no está en la LAN) · IP 192.168.50.20 → 10.0.x.y · TTL 64 · ID `0x0000` · DF · TCP 80 → puerto falsificado · SYN,ACK `0x012` · ventana 64240 · única opción MSS 1460 (cabecera 24 B) · 58 B. Info: `80 → 56561 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460`. Con cookies OFF solo 9 destinos reciben SYN/ACK, cada uno 3 veces (≈ 0,1 s, +1 s, +3 s): 27 paquetes. Con cookies ON, uno por SYN: 800 / 3 000 |
| C1.4 | SYN/ACK marcados «TCP Retransmission» | `tcp.analysis.retransmission && tcp.flags==0x012` | 18 / 18 | Son los reenvíos del temporizador de `SYN_RECV` del kernel de `web` (fase sin cookies, a ≈ 1,2 s y ≈ 3,2 s), no un segundo ataque |
| C1.5 | SYN del cliente legítimo | `ip.src==192.168.50.10 && tcp.flags==0x002` | 5 / 5 | Eth `analyst→web` · TTL 64 · ID variable · DF · TCP puerto efímero → 80 · ventana 64240 · opciones MSS 1460, SACK_PERM, TSval, NOP, WS=10 (×1024) (cabecera 40 B) · 74 B. Son 5: línea base (≈ 0,00 s), intento con cookies OFF y sus 2 retransmisiones (≈ 1,24 / 2,25 / 3,27 s) y mitigación (≈ 5,49 s) |
| C1.6 | SYN/ACK al cliente | `ip.dst==192.168.50.10 && tcp.flags==0x012` | 2 / 2 | Eth `web→analyst` · ID `0x0000` · DF · ventana 65160 · MSS 1460, SACK_PERM, TSval/TSecr, WS=10 (cabecera 40 B) · 74 B. Solo en los dos intentos que conectan |
| C1.7 | Datos y cierre del cliente | `ip.src==192.168.50.10 and (tcp.flags==0x018 or tcp.flags==0x011)` | 4 / 4 | PSH,ACK con 1 B (el `\n` de `echo >`): 67 B, ventana 64512 (campo 63 × 1024). FIN,ACK: 66 B. El servidor solo responde con ACK (nunca envía FIN) |
| C1.8 | Ausentes: ACK de los falsificados | `ip.src==10.0.0.0/16 && tcp.flags.ack==1` | 0 / 0 | Ningún origen falsificado completa el handshake: tampoco hay RST (`tcp.flags.reset==1` → 0), porque el gateway no reenvía |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado (rápido / completo) |
|---|---|---|
| Picos de SYN | *I/O Graphs*, intervalo 100 ms, filtro `tcp.flags==0x002` | Dos picos de ≈ 1 500 paquetes/s de 0,5 s (rápido) o 2,0 s (completo), separados ≈ 4 s |
| SYN sin completar el handshake | `ip.src==10.0.0.0/16 && tcp.flags.ack==1`; *Statistics → Conversations → IPv4* | 0 ACK y 0 RST de los falsificados. Casi todas sus conversaciones tienen 1 o 2 paquetes |
| Conexiones pendientes | `tcp.analysis.retransmission && tcp.flags==0x012`; consola de netlab (`SYN_RECV con cookies OFF=9`) | 9 destinos con 3 SYN/ACK; cola `SYN_RECV` = 9 (valor medido con *backlog* 8) |
| Muchas fuentes | *Statistics → Endpoints → IPv4* | 1 583 / 5 741 direcciones (1 581 / 5 739 falsificadas más `analyst` y `web`) |
| Patrón inusual / huella | Columnas `ip.id`, `tcp.window_size_value`, `eth.src` | ID `0x0000`, ventana 8192, sin opciones y siempre la MAC de `gen` |
| Antes / después de la mitigación | `ip.addr==192.168.50.10` y la tabla por ventanas de abajo | 1.ª inundación: 800 SYN → 9 destinos con SYN/ACK y el cliente sin respuesta. 2.ª: 800 SYN → 800 SYN/ACK y el cliente conecta |

**Conteo de SYN, SYN/ACK y ACK por ventana temporal** (lo que pide el procedimiento de la guía):

```bash
tshark -r evidencias_vivo/caso1/caso1_captura.pcap -q -z "io,stat,1,tcp.flags==0x002,tcp.flags==0x012,tcp.flags==0x010"
```

| Ventana (s) | SYN `0x002` rápido | SYN/ACK `0x012` rápido | ACK `0x010` rápido | SYN completo | SYN/ACK completo | ACK completo |
|---|---|---|---|---|---|---|
| 0–1 | 801 | 10 | 3 | 1 198 | 10 | 3 |
| 1–2 | 1 | 9 | 0 | 1 501 | 9 | 0 |
| 2–3 | 1 | 0 | 0 | 304 | 0 | 0 |
| 3–4 | 1 | 9 | 0 | 1 | 9 | 0 |
| 4–5 | 800 | 800 | 0 | 748 | 748 | 0 |
| 5–6 | 1 (hasta el fin) | 1 | 3 | 1 501 | 1 501 | 3 |
| 6–fin | — | — | — | 752 | 752 | 0 |
| **Total** | **1 605** | **829** | **6** | **6 005** | **3 029** | **6** |

Las ventanas de 1 s se desplazan unas décimas entre corridas; los totales no cambian. Los 6 ACK
puros (`0x010`) son del cliente legítimo y de las respuestas del servidor; ninguno es de un
origen falsificado.

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-01-VIVO` · evidencia `evidencias_vivo/caso1/caso1_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:47:48.135 a 17:47:53.657 (UTC−05:00); reloj del sistema sincronizado |
| Origen/destino | 1 581 IP 10.0.0.0/16 falsificadas (todas con MAC `02:aa:00:00:00:64`, `gen`) → 192.168.50.20:80/TCP. Respuestas de `web` hacia la MAC del gateway `02:aa:00:00:00:01`. Cliente 192.168.50.10 → :80 |
| Observación | 1 605 SYN sin ACK en 5,5 s; 1 600 con ventana 8192, sin opciones y `ip.id` 0x0000. 829 SYN/ACK (827 hacia 10.0.x.y). 0 ACK y 0 RST desde 10.0.x.y. Cliente: 3 SYN sin respuesta con cookies OFF; conecta con cookies ON |
| Hipótesis | Inundación SYN con orígenes falsificados. Alternativas benignas: pico legítimo de clientes, prueba de carga, reintentos tras un balanceador. Ninguna explica por sí sola 0 ACK de 1 581 orígenes con la misma huella |
| Validación | Filtros de C1.2, C1.3 y C1.8; `tshark -z io,stat,1,…` (tabla de arriba); *Endpoints → IPv4*. Resultado: ver «Qué revisar» |
| Severidad | Alta (ficha de netlab: impacto directo en disponibilidad). Impacto medido: con cookies OFF el cliente legítimo no conecta; con cookies ON sí. Probabilidad: a justificar por el equipo |
| Acción | SYN cookies, límite de tasa en el gateway y validar que no se bloquee a clientes legítimos. Riesgo de falsos positivos: picos legítimos. Verificación: 800 / 3 000 SYN/ACK sin retransmisiones y el cliente conectando durante la 2.ª inundación (completo). Responsable: ________ |
| Integridad | `caso1_captura.pcap`, 175 138 B, SHA-256 `a2486eb9…27ee` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. *I/O Graphs* con tres líneas (`tcp.flags==0x002`, `tcp.flags==0x012`, `tcp.flags==0x010`),
   intervalo 100 ms: la «gráfica temporal de SYN/ACK».
2. *Statistics → Conversations → Ethernet* (`gen↔web` 1 600 tramas; `web↔gw` 827) y *Endpoints →
   IPv4*: la «tabla de conexiones».
3. Lista de paquetes con `tcp.flags==0x002` y las columnas MAC origen, TTL, IP ID y Ventana.
4. Lista con `ip.addr==192.168.50.10`: la comparación antes/después del cliente.

**Regla de detección de netlab (LAB-01):** más de 100 IP de origen distintas, al menos 200 SYN y
menos del 20 % de SYN/ACK con ACK final. **Firma visible en Wireshark:**
`tcp.flags==0x002 and tcp.hdr_len==20 and tcp.window_size_value==8192`.

### Lo que NO prueba (síntoma ≠ evidencia)

- Wireshark marca 18 SYN/ACK como «TCP Retransmission» y los 827 SYN/ACK hacia 10.0.x.y con
  «The SYN packet does not contain a SACK PERM option». Lo primero es el reintento normal del
  kernel; lo segundo es consecuencia de que el SYN falsificado no trae opciones. Ninguno indica
  un fallo del servidor.
- El volumen de SYN por sí solo no confirma un ataque; lo confirman las cinco señales juntas
  (huella fija, 0 ACK, una sola MAC, 1 581 orígenes y temporalidad de ráfaga).
- La ficha de netlab dice «6 ACK finales (0,7 % de handshakes completos)». Esos 6 ACK no son de
  los orígenes falsificados: en Wireshark el valor exacto es **0 de 1 600**.
- La IP de origen es falsa. Solo la MAC (de laboratorio) identifica al emisor.

---

## Caso 2 — DNS tunneling

**Situación (guía):** tráfico DNS con consultas repetitivas o nombres de dominio inusualmente
largos. **Qué hace netlab:** `analyst` envía al resolver `dns` consultas benignas (tipo A, nombres
cortos) y consultas TXT cuya primera etiqueta es Base64 de cuatro frases fijas más un byte
contador, bajo `exfil-test.lab.internal`. Después `nft` limita UDP/53 en `dns` a 3 consultas/s y
se repite una ráfaga TXT marcada con `dns.id >= 0xf000`.

### Ejecutar

```bash
bin/netlab run caso2 --quick --wireshark
bin/netlab run caso2                                  # completo (60 TXT de evento)
wireshark -r evidencias/caso2_dnstunnel_lab.pcap      # PCAP didáctico del informe (Anexo C)
```

Duración medida: 15,8 s (rápido) · 21,0 s (completo). Captura: 114 / 192 paquetes.

### Fases y tiempos

| Fase | Qué hace netlab | Rápido | Completo |
|---|---|---|---|
| 1 Línea base | Resolver activo; consultas A benignas a 5/s | 6 consultas, 0,00–1,00 s | 15, 0,00–2,80 s |
| 2 Evento | Consultas TXT Base64 a 7/s | 30, 1,45–5,59 s | 60, 3,18–11,61 s |
| 3 Mitigación | `nft`: 3 consultas/s con ráfaga de 3 hacia UDP/53 del resolver; 30 consultas TXT a 15/s con `dns.id >= 0xf000` | 6,12–8,05 s | 12,19–14,12 s |
| 4 Verificación | Firma: longitud, entropía, proporción TXT | Sin tráfico nuevo | — |

### Componentes en Wireshark

Cada fase usa su propio socket UDP: en *Statistics → Conversations → UDP* hay **3 conversaciones**
(benigna 12 / 30 tramas, evento 60 / 120, mitigación 38 / 38).

| ID | Componente | Filtro de aislamiento | Paquetes (rápido / completo) | Campos exactos |
|---|---|---|---|---|
| C2.1 | ARP | `arp` | 4 / 4 | 42 B. *Who has .53? Tell .10* con su respuesta (0,00 s) y una sonda *Who has .10? Tell .53* con su respuesta (≈ 5 s) |
| C2.2 | Consulta A benigna | `dns.qry.type==1 && dns.flags.response==0` | 6 / 15 | Eth `analyst→dns` · IP .10 → .53 · TTL 64 · DF · ID variable · UDP puerto efímero → 53 · DNS flags `0x0100` (RD) · 1 pregunta · nombre `{www, mail, intranet, dns1, ntp, web, api, cdn}.lab.internal` · `dns.id` aleatorio < 0x8000 (el primero `0x0bb9`) · 76–81 B |
| C2.3 | Respuesta A | `dns.qry.type==1 && dns.flags.response==1` | 6 / 15 | Eth `dns→analyst` · flags `0x8400` (QR y AA; RD y RA en 0) · 1 respuesta A 192.0.2.10, TTL 30 · 92–97 B |
| C2.4 | Consulta TXT del evento | `dns.qry.type==16 && dns.flags.response==0 && dns.id<0xf000` | 30 / 60 | Eth `analyst→dns` · IP .10 → .53 · TTL 64 · DF · UDP puerto efímero (uno por fase) → 53 · flags `0x0100` · TXT (16), clase IN · nombre `<etiqueta>.exfil-test.lab.internal` · etiqueta Base64 de **32 o 36** caracteres · `dns.id` aleatorio < 0x8000 · 116 o 120 B. Info: `Standard query 0x7a5f TXT dGhpcyBpcyB0ZXN0IGRhdGEgY2h1bmsA.exfil-test.lab.internal` |
| C2.5 | Respuesta TXT del evento | `dns.qry.type==16 && dns.flags.response==1 && dns.id<0xf000` | 30 / 60 | Eth `dns→analyst` · flags `0x8400` · 1 respuesta TXT `lab-demo-record` (15 B), TTL 30 · 144 o 148 B. Todas las consultas del evento se responden: 7/s no activa el límite |
| C2.6 | Consulta TXT bajo mitigación | `dns.id>=0xf000 && dns.flags.response==0` | 30 / 30 | Igual que C2.4, con `dns.id` = `0xf000` + i (de `0xf000` a `0xf01d`), puerto UDP propio y 15/s |
| C2.7 | Respuesta TXT bajo mitigación | `dns.id>=0xf000 && dns.flags.response==1` | 8 / 8 | Solo 8 de 30: la ráfaga de 3 más ≈ 3/s. Igual que C2.5 |
| C2.8 | Consultas sin respuesta | `dns.id>=0xf000 && dns.flags.response==0 && !dns.response_in` | 22 / 22 | Descartadas por `nft` antes de llegar al servidor. No hay RST ni ICMP: la caída es silenciosa. En `tshark` añade `-2` |

Las etiquetas de C2.4 decodifican a texto legible más un byte contador (`i mod 256`), con cuatro
frases en rotación: `dGhpcyBpcyB0ZXN0IGRhdGEgY2h1bmsA` → `this is test data chunk` + `0x00`;
`aGVsbG8gd29ybGQgdHVubmVsaW5nIGRhdGEB` → `hello world tunneling data` + `0x01`. Longitudes de la
primera etiqueta en las consultas TXT: 32 (16 / 23 consultas) y 36 (44 / 67); las benignas miden 3 a 8.

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado (rápido / completo) |
|---|---|---|
| Subdominios largos | `len(dns.qry.name) > 40` y *Statistics → DNS → Qname Len* | 98 / 158 tramas (consultas y respuestas). Nombres de 56 o 60 caracteres frente a 16–21 de los benignos. Qname Len promedio 55,14 (16–60) / 52,95 (16–60) |
| Alta entropía | Decodificar la etiqueta: `base64 -d <<< "<etiqueta>"`; ficha de netlab | Texto legible + 1 byte. Entropía media 3,98 / 3,83 bits/car, calculada por netlab (Wireshark no la calcula) |
| Alta frecuencia | *I/O Graphs* con `dns.flags.response==0`, 1 s; *Statistics → DNS → Rate* | 5/s benigno, 7/s evento, 15/s mitigación |
| Respuestas y tamaños atípicos | *Statistics → DNS → Query Type* | TXT 98 de 110 (89,09 %) / 158 de 188 (84,04 %). Tiempo petición-respuesta medio 0,68 ms (0,20–2,38) / 0,61 ms (0,30–1,74) |
| Dominio y destino | Tabla por host y dominio (comando de abajo) | 60 / 90 consultas de 192.168.50.10 a `exfil-test.lab.internal` y 6 / 15 a `lab.internal`; todas hacia 192.168.50.53 |
| Mitigación | `dns.id >= 0xf000` | 30 consultas, 8 respuestas, 22 sin respuesta |

**Tabla por host y dominio** (guía: «tabla por host/dominio»):

```bash
tshark -r evidencias_vivo/caso2/caso2_captura.pcap -Y 'dns.flags.response==0' -T fields -e ip.src -e dns.qry.name \
  | awk -F'\t' '{d=$2; sub(/^[^.]*\./,"",d); c[$1" "d]++} END{for (k in c) print c[k], k}' | sort -rn
# rápido:   60 192.168.50.10 exfil-test.lab.internal    /    6 192.168.50.10 lab.internal
# completo: 90 192.168.50.10 exfil-test.lab.internal    /   15 192.168.50.10 lab.internal
```

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-02-VIVO` · `evidencias_vivo/caso2/caso2_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:48:12.940 a 17:48:20.639 (UTC−05:00) |
| Origen/destino | 192.168.50.10 (`02:aa:00:00:00:0a`) → 192.168.50.53:53/UDP (`02:aa:00:00:00:35`); tres puertos UDP de origen, uno por fase |
| Observación | 66 consultas y 44 respuestas DNS. 60 consultas TXT bajo `exfil-test.lab.internal` con primera etiqueta Base64 de 32 o 36 caracteres; 6 consultas A de 3–8 caracteres. 7 consultas/s en el evento. 22 de 30 consultas de la ráfaga final sin respuesta |
| Hipótesis | Exfiltración por túnel DNS en etiquetas Base64. Alternativas benignas: telemetría, antivirus o CDN con subdominios dinámicos; se distinguen por dominio base, tipo de registro y tasa, y deben contrastarse con el log del resolver |
| Validación | Filtros C2.4–C2.8; *Statistics → DNS*; tabla por host y dominio. Resultado en «Qué revisar» |
| Severidad | Alta (ficha: posible salida encubierta de datos). Probabilidad e impacto en producción: a justificar por el equipo |
| Acción | Forzar el resolver autorizado, registrar consultas y filtrar DNS; investigar el host antes de bloquear. Límite `nft` de 3/s verificado (8 de 30 respondidas). Riesgo de falsos positivos: subdominios dinámicos legítimos. Responsable: ________ |
| Integridad | `caso2_captura.pcap`, 15 758 B, SHA-256 `be15754b…5161` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. Captura filtrada: lista de paquetes con `dns.qry.name contains "exfil-test"` y las columnas `dns.id` y longitud.
2. *Statistics → DNS* (totales, tipos TXT/A, Qname Len).
3. *Statistics → Conversations → UDP* (las 3 conversaciones) y la tabla por host y dominio.
4. Panel de detalles de una consulta TXT y de su respuesta (flags `0x0100` y `0x8400`).

**Regla de detección de netlab (LAB-02):** etiqueta media > 25 caracteres, entropía > 3,5 bits/car,
más del 80 % de consultas TXT y más de 50 consultas.

### Lo que NO prueba

- El carácter sin conexión de UDP no vuelve sospechoso al DNS. La señal es la combinación de
  longitud, tasa, tipo TXT y un único dominio base.
- La cifra «Consultas DNS: 110» de la ficha suma consultas y respuestas (66 + 44). En Wireshark,
  consultas = `dns.flags.response==0`.
- Aquí no hay canal de retorno real: la respuesta es siempre `lab-demo-record`.
- La captura no dice qué proceso generó las consultas; hay que correlacionar con el host de origen.

---

## Caso 3 — Exposición de servicios

**Situación (guía):** el servidor presenta servicios abiertos que podrían estar innecesarios o
débilmente configurados. **Qué hace netlab:** `web` levanta 10 *listeners* con banner que imitan
servicios heredados (21, 22, 23, 25, 80, 443, 445, 3306, 8080, 8443). `analyst` los inventaría
conectándose a cada uno, intenta 5 inicios de sesión FTP en claro, `nft` descarta 21, 23 y 8080 en
`web`, y se reinventaría.

### Ejecutar

```bash
bin/netlab run caso3 --quick --wireshark     # el caso no depende de --quick: el tráfico es el mismo
bin/netlab run caso3
```

Duración medida: 11,5 s (rápido) · 9,3 s (completo). Captura: ≈ 202 paquetes (201 o 202 según la corrida).

### Fases y tiempos

| Fase | Qué hace netlab | En la captura |
|---|---|---|
| 1 Inventario | Una conexión TCP por puerto; el servidor envía su banner y cierra | 0,00–0,01 s: 10 conexiones |
| 2 Credenciales en claro | 5 conexiones a :21 con `USER admin` y `PASS secreto123` | 0,05–0,07 s |
| 3 Mitigación | `nft` descarta TCP 21, 23 y 8080 en `web` | Sin tráfico |
| 4 Verificación | Reinventario con espera de 1,0 s por puerto sin respuesta | 0,34–3,35 s: 7 puertos responden; 21, 23 y 8080 reciben 1 SYN sin respuesta cada uno |

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| C3.1 | ARP | `arp` | 2 | 42 B. *Who has .20? Tell .10* y su respuesta, en 0,00 s |
| C3.2 | SYN del cliente (inventario, FTP y reinventario) | `ip.src==192.168.50.10 and tcp.flags==0x002` | 25 | Eth `analyst→web` · TTL 64 · DF · TCP puerto efímero → {21, 22, 23, 25, 80, 443, 445, 3306, 8080, 8443} · ventana 64240 · MSS 1460, SACK_PERM, TSval, NOP, WS=10 (cabecera 40 B) · 74 B. 25 = 10 inventario + 5 FTP + 10 reinventario |
| C3.3 | SYN/ACK del servidor | `ip.src==192.168.50.20 and tcp.flags==0x012` | 22 | Eth `web→analyst` · ventana 65160 · mismas opciones · 74 B. 25 − 3 sin respuesta = 22 |
| C3.4 | Banner FTP | `ftp.response.code==220` | 6 | 20 B: `220 (vsFTPd 2.3.4)\r\n`. Uno del inventario y cinco de los inicios de sesión |
| C3.5 | `USER` en claro | `ftp.request.command=="USER" && ftp.request.arg=="admin"` | 5 | Segmento propio de 12 B (`USER admin\r\n`) |
| C3.6 | `PASS` en claro | `ftp.request.command=="PASS" && ftp.request.arg=="secreto123"` | 5 | Segmento propio de 17 B (`PASS secreto123\r\n`). El *listener* no implementa FTP: no hay respuestas 331 ni 530 |
| C3.7 | Banners SSH, SMTP y Telnet | `tcp.srcport in {22, 23, 25} and tcp.len>0` | 5 | 22: 21 B `SSH-2.0-OpenSSH_9.6` (×2). 25: 32 B `220 lab.internal ESMTP Postfix` (×2). 23: 28 B, `FF FD 18` más `Ubuntu 24.04 LTS\r\nlogin: ` (×1; la 2.ª conexión está filtrada) |
| C3.8 | Banners tipo HTTP | `tcp.srcport in {80, 443, 8080, 8443} and tcp.len>0` | 7 | 80: 70 B, `Server: Apache/2.4.49 (Unix)`, cuerpo `ok` (×2). 443: 49 B, mismo `Server` (×2). 8080: 69 B, `Apache-Coyote/1.1 (Tomcat 9.0.70)`, cuerpo `Console` (×1). 8443: 42 B, `Tomcat 9.0.70` (×2). **443 y 8443 no hablan TLS**: es HTTP en claro |
| C3.9 | Banners SMB y MySQL | `tcp.srcport in {445, 3306} and tcp.len>0` | 4 | 445: 10 B `SMB 4.17\r\n` (Wireshark lo muestra como *NBSS Continuation*). 3306: 16 B (`J\0\0\0\n8.0.32-lab\0`), sin disecar como MySQL (×2 cada uno) |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado |
|---|---|---|
| Servicios expuestos sin necesidad | *Statistics → Conversations → TCP* | 25 conversaciones de `analyst` a `web`; 22 con SYN/ACK |
| Software sin soporte | Banners de C3.4–C3.9 | vsFTPd 2.3.4, OpenSSH_9.6, Postfix, Apache/2.4.49, Tomcat 9.0.70, MySQL 8.0.32 (versiones elegidas por tener CVE públicas) |
| Protocolos en texto claro | *Analyze → Follow → TCP Stream* sobre una conexión :21 | `USER admin` y `PASS secreto123` legibles. Anonimiza antes de adjuntar |
| Intentos de autenticación fallidos | — | No se observan: el *listener* no responde 331/530. Solo se ve el intento en claro |
| Antes y después de la mitigación | *Conversations → TCP* | 3 conversaciones con 0 paquetes de vuelta (puertos 21, 23, 8080): descarte silencioso. Sin firewall, un puerto cerrado respondería RST. Los otros 7 siguen respondiendo |
| Protocolos presentes | *Statistics → Protocol Hierarchy* | `ftp`, `ssh`, `telnet`, `smtp`, `http`, `nbss` |
| Prioridad (matriz riesgo × criticidad, ficha de netlab) | `caso3_ficha.md` | 21→25, 23→20, 80→16, 8080→16, 3306→12, 25→9, 445→9, 443→4, 8443→4, 22→2. Críticos (≥ 16): 21, 23, 80, 8080 |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-03-VIVO` · `evidencias_vivo/caso3/caso3_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:47:34.326 a 17:47:37.482 (UTC−05:00) |
| Origen/destino | 192.168.50.10 (`…:0a`) → 192.168.50.20 (`…:14`), TCP 21, 22, 23, 25, 80, 443, 445, 3306, 8080, 8443 |
| Observación | 10 puertos respondieron con banner. 5 intentos FTP enviaron `USER admin` y `PASS secreto123` en claro. Tras el `nft`, 21, 23 y 8080 dejaron de responder y los otros 7 siguieron |
| Hipótesis | Servicios heredados sin necesidad operativa, con cifrado ausente o versiones con CVE públicas. Alternativas benignas: servicios legítimos; estar en escucha no implica ser alcanzable si el firewall filtra |
| Validación | Filtros C3.2–C3.9; *Conversations → TCP*; *Follow TCP Stream*. Resultado en «Qué revisar» |
| Severidad | Media-alta (ficha): exposición con riesgo priorizable; cuatro servicios críticos |
| Acción | Cerrar FTP, Telnet y la consola; atar servicios locales a loopback; preferir SFTP/HTTPS; MFA y parcheo. Verificación: el reinventario muestra 21, 23 y 8080 sin respuesta. Responsable: ________ |
| Integridad | `caso3_captura.pcap`, 17 676 B, SHA-256 `d833327b…9999` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. *Follow TCP Stream* de una conexión FTP (con la credencial ficticia visible o tachada).
2. *Statistics → Protocol Hierarchy*.
3. *Conversations → TCP* con las 3 conversaciones sin respuesta resaltadas.
4. La ficha `caso3_ficha.md` (inventario y matriz riesgo/criticidad).

### Lo que NO prueba

- Los *listeners* son banners de laboratorio, no servicios reales: no hay vulnerabilidad ni
  explotación. Exposición, vulnerabilidad y explotación son tres cosas distintas.
- El banner puede estar falseado: la versión se confirma con el inventario del sistema, no solo
  con la captura.
- Los puertos 443 y 8443 no tienen TLS aquí; no deduzcas cifrado por el número de puerto.

---

## Caso 4 — Anomalías IA/ML

**Situación (guía):** el equipo debe proponer una defensa inteligente que identifique desviaciones
frente al tráfico normal. **Qué hace netlab:** durante ≈ 7 s genera tráfico benigno (DNS tipo A,
conexiones TCP al :80 y `ping`), luego tres ráfagas (SYN flood, escaneo SYN, ICMP grande), extrae 7
características por ventana de 1 s y las evalúa con un z-score robusto y un Isolation Forest.
**Wireshark no ve el modelo**: ve el tráfico que lo alimenta.

### Ejecutar

```bash
bin/netlab run caso4 --quick --wireshark       # con o sin --quick el tráfico es idéntico
```

Duración medida: 22,3 s (rápido) · 19,8 s (completo). Captura: 1 766 paquetes en ambos modos.

### Fases y tiempos (corrida rápida; la completa va ≈ 0,5 s antes)

| Fase | Qué hace netlab | En la captura |
|---|---|---|
| 1 Línea base | 4 repeticiones de: 3 consultas DNS A, 1 conexión TCP a :80 y 2 `ping` de `gen` a `web` | 0,00–7,39 s (DNS hasta 6,60; TCP 1,05–6,98; ping 1,06–7,39) |
| 2 Ataques | SYN flood (600 SYN a 600 pps), escaneo (202 SYN a 600 pps), ICMP (20 Echo Request a 7,5/s) | Flood 7,86–8,85 s (SYN/ACK hasta 10,95); escaneo 9,01–9,35 s; ICMP 9,55–12,08 s |
| 3 Evaluación | Características por ventana de 1 s y modelos | Sin tráfico |

### Componentes en Wireshark (idénticos en rápido y completo)

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| C4.1 | ARP | `arp` | 12 | 42 B; resoluciones entre `analyst`, `gen`, `web`, `dns` y sondas posteriores |
| C4.2 | DNS benigno (consultas y respuestas) | `dns` | 24 | 12 consultas A (`dns.id` < 0x8000, 76–81 B) y 12 respuestas (192.168.50.10 ↔ 192.168.50.53; A 192.0.2.10, TTL 30; 92–97 B) |
| C4.3 | SYN HTTP benigno | `ip.src==192.168.50.10 and tcp.dstport==80 and tcp.flags==0x002` | 4 | Eth `analyst→web` · TCP puerto efímero → 80 · ventana 64240 · opciones (40 B) · 74 B |
| C4.4 | Banner HTTP | `http.response` | 4 | `web→analyst`, 136 B (70 B de datos): `HTTP/1.1 200 OK`, `Server: Apache/2.4.49 (Unix)`, cuerpo `ok` |
| C4.5 | RST del analista | `ip.src==192.168.50.10 and tcp.flags==0x004` | 4 | 54 B. El cliente cierra con datos sin leer: es un RST **benigno** que Wireshark también marca |
| C4.6 | Ping de `gen` | `icmp.type==8 and frame.len==98` | 8 | Eth `gen→web` · IP .100 → .20 · ID variable · DF · 98 B (56 B de datos). Respuestas: `icmp.type==0 and frame.len==98`, 8 |
| C4.7 | SYN flood | `ip.src==10.0.0.0/16 and tcp.flags==0x002` | 600 | Igual que C1.2 (ventana 8192, sin opciones, ID `0x0000`, 54 B, MAC de `gen`). Primero: 10.0.68.146:56561 |
| C4.8 | SYN/ACK hacia 10.x | `ip.dst==10.0.0.0/16 and tcp.flags==0x012` | 634 | Igual que C1.3 (a MAC `gw`, 58 B). 600 + 34 reintentos del kernel (Wireshark marca 34 «suspected retransmission») |
| C4.9 | SYN de escaneo | `ip.src==192.168.50.100 and tcp.flags==0x002` | 202 | Eth `gen→web` · TTL 64 · ID `0x0000` · DF · puerto origen 40000–60000 aleatorio → destino **1…200 ascendente, más 3306 y 8080** · ventana **1024** · sin opciones · 54 B. Primero: destino 1, origen 47428 |
| C4.10 | RST/ACK de puertos cerrados | `ip.src==192.168.50.20 and tcp.flags==0x014` | 198 | Eth `web→gen` · 54 B · ventana 0 · ack 1 · ID `0x0000` |
| C4.11 | SYN/ACK de puertos abiertos | `ip.dst==192.168.50.100 and tcp.flags==0x012` | 4 | Puertos 22, 80, 3306 y 8080 · ventana 64240 · MSS 1460 (24 B de cabecera) · 58 B |
| C4.12 | RST del escáner | `ip.src==192.168.50.100 and tcp.flags==0x004` | 4 | Uno por cada SYN/ACK: el kernel de `gen` no tiene socket; es el rastro del escaneo *half-open* |
| C4.13 | Flood ICMP | `icmp.ident==0x1337 and icmp.type==8` | 20 | Eth `gen→web` · ID `0x0000` · DF · `icmp.ident` 0x1337 · seq 0–19 · 1 514 B (1 472 B de datos, byte único = seq mod 256). Respuestas `icmp.type==0` con el mismo ident: 20 |

### Ventanas de 1 s que ve el modelo (corrida de medición; ejemplo)

Solo cuentan los paquetes IP (el ARP se excluye). Por ejemplo, la ventana *w* = 7 es
`frame.time_relative >= 7 and frame.time_relative < 8`.

| w | Paquetes IP | `syn_ratio` | `bytes_pkt` | `unique_dsts` | `icmp_ratio` | Qué hay |
|---|---|---|---|---|---|---|
| 0, 2, 4 | 6 | 0,00 | 86,0 | 2 | 0,00 | Solo DNS |
| 1, 3 | 12 | 0,12 | 82,9 | 4 | 0,33 | DNS, HTTP, ping |
| 5, 6 | 14 | 0,12 | 81,9–83,1 | 6 | 0,14–0,29 | Igual, con más destinos |
| 7 | 176 | 0,50 | 56,5 | 90 | 0,01 | Empieza el SYN flood |
| 8 | 1 043 | 0,49 | 56,0 | 531 | 0,00 | SYN flood y sus SYN/ACK |
| 9 | 416 | 0,50 | 82,1 | 406 | 0,02 | Escaneo e inicio del ICMP |
| 10 | 31 | 0,00 | 715,5 | 19 | 0,45 | ICMP y restos |
| 11, 12 | 16 y 2 | 0,00 | 1 514,0 | 2 | 1,00 | Solo ICMP de 1 514 B |

Equivalencias de las 7 características en Wireshark: `syn_ratio` = `tcp.flags==0x002` ÷ `tcp` en la
ventana · `dur_seg` = 1 (constante) · `bytes_pkt` = media de `frame.len` · `unique_dsts` = pares
(`ip.dst`, puerto destino) distintos (*Conversations*) · `fin_ratio` = `tcp.flags.fin==1` ÷ `tcp` ·
`dns_label_len` = longitud de la primera etiqueta de `dns.qry.name` · `icmp_ratio` = `icmp` ÷ `ip`.
Con 13 ventanas, netlab entrenó con 4 benignas y marcó 6 anómalas (Isolation Forest) y 10 (z-score).
En la corrida del repositorio fueron 12 ventanas, 3 de entrenamiento, 6 y 10; las cifras varían
unas unidades entre corridas.

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado |
|---|---|---|
| Línea base | C4.2–C4.6 y *I/O Graphs* a 1 s | 6–16 paquetes/s hasta ≈ 7 s; solo DNS A, HTTP :80 y ping de 98 B |
| Desviación sostenida | *I/O Graphs* a 1 s sin filtro | 178, 1 043 y 416 paquetes en los tres segundos de ataque; luego 31, 16, 2 |
| Cada ventana anómala se explica con evidencia de red | w7 y w8: C4.7 y C4.8; w9: C4.9–C4.12; w10–w12: C4.13 | Tres huellas distintas: ventana 8192 (flood), 1024 (escaneo) e ICMP de 1 514 B |
| Score alto no es prueba | `caso4_ficha.md`, «Top anómalas» | En la corrida de medición, 4 de las 5 ventanas con mayor score (w6, w5, w1, w3) eran tráfico benigno y la primera de ataque (w7) quedó quinta. En la del repositorio, 3 de 5 (w0, w3, w5). El ranking cambia entre corridas |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-04-VIVO` · `evidencias_vivo/caso4/caso4_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:48:35.321 a 17:48:46.794 (UTC−05:00) |
| Origen/destino | Benigno: 192.168.50.10 → .53 (DNS) y → .20:80; 192.168.50.100 → .20 (ping). Ataques: 10.0.0.0/16 → .20:80; 192.168.50.100 → .20 (escaneo e ICMP) |
| Observación | 1 766 paquetes en 11,5 s. 6–16 paquetes/s durante ≈ 7 s y luego 178, 1 043 y 416 paquetes/s. 600 SYN con ventana 8192, 202 SYN con ventana 1024, 20 Echo Request de 1 514 B |
| Hipótesis | Desviación de la línea base por ráfagas de SYN, escaneo e ICMP. Alternativas benignas: cambios legítimos de carga, respaldos, picos de clientes |
| Validación | Filtros C4.7–C4.13; ficha: 13 ventanas, 4 de entrenamiento, 6 anómalas (IF), 10 (z-score) |
| Severidad | Media (ficha): señal de triage, no prueba de ataque |
| Acción | Revisión humana de cada ventana anómala; no bloquear por el score; vigilar la deriva del modelo; proteger los datos de entrenamiento. Responsable: ________ |
| Integridad | `caso4_captura.pcap`, 186 608 B, SHA-256 `d371fb70…276c` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. *I/O Graphs* a 1 s: total de paquetes y tres líneas (`tcp.flags==0x002 and ip.src==10.0.0.0/16`,
   `ip.src==192.168.50.100 and tcp.flags==0x002`, `icmp`).
2. *Conversations → TCP* (el escaneo genera 202 conversaciones de un paquete hacia puertos distintos).
3. La ficha `caso4_ficha.md` y la tabla de ventanas.

### Lo que NO prueba

- Un score alto es una señal para investigar, no una prueba. El ranking medido puso ventanas
  benignas por encima de las de ataque.
- **Límite frente a la guía:** esta evaluación entrena con las ventanas benignas y puntúa todas,
  incluidas las de entrenamiento. La guía pide separar entrenamiento y evaluación por tiempo o
  sesión. Documenta la limitación en el informe. En la captura en vivo no hay etiquetas, así que
  no hay matriz de confusión; las métricas del informe vienen del conjunto sintético (`caso4_ml/`).

---

## Caso 5 — TCP RST inesperados

**Situación (guía):** aplicaciones reportan sesiones TCP que terminan abruptamente o se reinician.
**Qué hace netlab:** `analyst` abre 6 sesiones a `web`:443 y las deja inactivas. Un «gateway» de
laboratorio (`gw`) las corta con un RST ≈ 3 s después. El RST lleva la IP del servidor (forjada en
capa 3) y la MAC del gateway (capa 2).

### Ejecutar

```bash
bin/netlab run caso5 --quick --wireshark                    # timeout (por defecto)
bin/netlab run caso5 --quick --variant inject --wireshark   # contraste: RST fuera de ventana
wireshark -r evidencias/caso5_tcpreset_lab.pcap             # PCAP didáctico del informe (Anexo C)
```

Duración medida: 16,1 s / 20,6 s (variante `inject`: 16,6 s / 21,5 s). El tráfico es el mismo en
rápido y completo (28 paquetes); cambia solo cuánto espera el cliente (`hold` de 9 s o 14 s).

### Fases y tiempos

| Fase | Qué hace netlab | En la captura |
|---|---|---|
| 1 Línea base | `web` acepta :443 y mantiene sesiones; arrancan el sniffer (en `lab-sw`) y el inyector (en `gw`) | Sin tráfico propio |
| 2 Evento | `analyst` abre 6 sesiones y las deja inactivas; a los ≈ 3 s `gw` emite un RST por sesión | Handshakes en 0,00–0,01 s; RST a 3,10 s; ARP de refresco a ≈ 5,17 s |
| 3 Verificación | Firma: 0 FIN, secuencia válida, MAC del gateway | Sin tráfico nuevo |

### Componentes en Wireshark (variante por defecto)

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| C5.1 | ARP | `arp` | 4 | 42 B. *Who has .20? Tell .10* (0,00 s) y *Who has .10? Tell .20* (≈ 5,17 s), con sus respuestas |
| C5.2 | SYN | `ip.src==192.168.50.10 and tcp.flags==0x002` | 6 | Eth `analyst→web` · TCP puerto efímero → 443 · ventana 64240 · opciones (40 B) · 74 B |
| C5.3 | SYN/ACK | `ip.src==192.168.50.20 and tcp.flags==0x012` | 6 | Eth `web→analyst` · ventana 65160 · ID `0x0000` · 74 B |
| C5.4 | ACK del handshake | `ip.src==192.168.50.10 and tcp.flags==0x010` | 6 | 66 B. Tras él, las sesiones no mueven ningún byte |
| C5.5 | **RST forjado** | `tcp.flags.reset==1` | 6 | Eth **`gw→analyst`** (`02:aa:00:00:00:01` → `02:aa:00:00:00:0a`) · IP **192.168.50.20** → 192.168.50.10 · TTL 64 · ID `0x0000` · DF · TCP 443 → puerto del cliente · flags **RST puro `0x004`** (sin ACK) · seq relativo **1** (= ISN del servidor + 1) · ack 0 · ventana 0 · sin opciones (20 B) · 54 B. Info: `443 → 41122 [RST] Seq=1 Win=0 Len=0`. Los 6 llegan a 3,10 s, en 1,2 ms |
| C5.6 | Ausentes: FIN y datos | `tcp.flags.fin==1 or tcp.len>0` | 0 | Ninguna sesión se cerró con FIN ni transportó bytes |

**Variante `--variant inject`** (46 paquetes en rápido y en completo): el RST lleva seq relativo
**50000** (ISN + 50 000, fuera de ventana). Medido: `tcp.flags.reset==1 and tcp.seq==50000` → 6;
`tcp.analysis.duplicate_ack` → 6 (el cliente contesta cada RST con un ACK de 66 B); las sesiones
siguen vivas y `tcp.flags.fin==1` → 6, a los 9,00 s (rápido) o 14,00 s (completo).

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado |
|---|---|---|
| RST fuera de contexto | `tcp.flags.reset==1`; *Analyze → Expert Information* | 6 RST hacia `analyst`, sobre sesiones :443 establecidas sin datos. Experto: 6 «Connection reset (RST)» (*Warning*) |
| Frecuencia inusual | Columna *Time* | 6 RST en 1,2 ms, a 3,10 s del handshake |
| Sesiones truncadas | `tcp.flags.fin==1` y `tcp.len>0` | 0 y 0: ninguna sesión se cerró con FIN ni envió datos |
| Inconsistencia capa 2 / capa 3 (**el hallazgo**) | Columnas `eth.src` e `ip.src`; `eth.src==02:aa:00:00:00:01 and tcp.flags.reset==1` | IP origen = servidor (.20) pero MAC origen = gateway (`…:01`): 6 de 6. Con nombres (§3.3): IP `lab-web`, MAC `lab-gw` |
| Secuencia válida | *Info* (`Seq=1`) y `tcp.seq_raw` frente al `tcp.seq_raw` del SYN/ACK | RST = ISN + 1: dentro de ventana, coherente con el *timeout* de un dispositivo con estado |
| Tiempo | Detalle del RST → *[Timestamps] Time since first frame in this TCP stream* | 3,10 s (3,04–3,13 s en otras corridas) |
| Contraste con inyección | Variante `inject` | `Seq=50000`, 6 ACK duplicados y sesiones que sobreviven |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-05-VIVO` · `evidencias_vivo/caso5/caso5_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:47:58.662 a 17:48:04.014 (UTC−05:00) |
| Origen/destino | RST: 192.168.50.20:443 (MAC `02:aa:00:00:00:01`) → 192.168.50.10:<6 puertos efímeros>. Sesiones: 192.168.50.10 → 192.168.50.20:443/TCP |
| Observación | 6 handshakes en 3 ms. 3,10 s después, 6 RST puros (ventana 0, ack 0, seq relativo 1) con IP del servidor y MAC del gateway. 0 FIN y 0 bytes de datos |
| Hipótesis | *Timeout* de la tabla de estados de un gateway (RST con secuencia válida tras inactividad, un solo emisor, cero datos). Alternativas benignas: cierre de la aplicación, reinicio de servicio, política de firewall, pérdida de conectividad. No se infiere MITM |
| Validación | Filtros C5.5 y C5.6; contraste con `--variant inject`. Confirmar con el log del gateway |
| Severidad | Media (ficha): no hay evidencia de inyección |
| Acción | Validar contra el log del gateway; TLS correctamente validado, segmentación y detección IDS. Responsable: ________ |
| Integridad | `caso5_captura.pcap`, 2 248 B, SHA-256 `bd336042…8076` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. Lista con `tcp.flags.reset==1` y las columnas `eth.src` e `ip.src` visibles (la discrepancia MAC/IP).
2. *Analyze → Expert Information* (6 *Connection reset*).
3. Detalle de un RST: capa Ethernet (origen `…:01`), IP (origen .20) y TCP (flags `0x004`, seq 1).
4. «Tabla de flujos afectados»: `tshark -r … -Y 'tcp.flags.reset==1' -T fields -e frame.time_relative -e eth.src -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.stream`.

**Regla de detección de netlab (LAB-05):** RST con secuencia válida, un solo emisor (IP y MAC) y 0
bytes de aplicación se interpretan como *timeout*; cualquier otra combinación genera la alerta
«RST fuera de patrón» y pide correlación.

### Lo que NO prueba

- Un RST no prueba un ataque ni un MITM («no inferir MITM solo por observar RST», guía). La
  captura sola no distingue un *timeout* legítimo de un inyector que forje IP y secuencia válidas:
  hace falta el log del gateway. En este laboratorio el emisor es una herramienta propia
  (`netlab.tools.rst_gateway`).
- Los filtros que parten de `ip.src==192.168.50.1` **no encuentran nada** en la captura en vivo
  (0 paquetes): el RST sale con la IP del servidor. En el PCAP didáctico del informe sí (234).
  Usa la MAC (Anexo D).

---

## Caso 6 — Reflexión/amplificación UDP

> **Antes de ejecutar.** La guía dice «No generar tráfico de amplificación: usar PCAP de
> entrenamiento o contadores agregados simulados» (§1.3). Ejecuta `netlab run caso6` solo con
> autorización expresa del docente. Si no la tienes, usa la alternativa de abajo. Esta sección
> describe las capturas que ya generó `netlab` dentro del laboratorio aislado.

**Situación (guía):** volumen inusual de respuestas UDP, posiblemente desproporcionado respecto a
las solicitudes. **Qué hace netlab:** `gen` envía consultas DNS TXT de 77 B con IP de origen
falsificada = `analyst` (la «víctima») al resolver `dns`, configurado para amplificar (6 registros
TXT de relleno de 200 B). `dns` responde 1 383 B a `analyst`, que no preguntó nada. Después `nft`
limita UDP/53 a 5 consultas/s.

### Ejecutar

```bash
bin/netlab run caso6 --protocol both                             # completo: DNS + NTP
bin/netlab run caso6 --quick --protocol ntp --wireshark           # solo NTP; cinco fases
bin/netlab run caso6 --quick --protocol dns                      # solo DNS; requiere autorización (§1.3)
bin/netlab run caso6 --quick --protocol both --wireshark          # rápido: DNS + NTP
.venv/bin/python caso6_mitigacion/verificar_configuracion.py     # alternativa que respeta la guía
```

`--protocol` acepta `dns`, `ntp` o `both`; si se omite, se ejecutan ambos. Cada
modo vuelve a generar `evidencias_vivo/caso6/`. La captura que está guardada ahora
corresponde a `--protocol ntp`: 118 paquetes (4 ARP y 114 NTP), 12 340 B y
8,476 s (18:59:19.792–18:59:28.268, UTC−05:00). No contiene DNS. Para obtener
ambos protocolos en una sola captura, ejecuta `bin/netlab run caso6 --protocol both`.

La corrida NTP tiene cinco etapas: línea base, carga normal, límite de tasa,
recuperación y verificación. Son 70 solicitudes estándar de 48 B; 44 reciben
respuesta. Las 26 restantes se descartan durante la fase limitada a 5 respuestas/s.
No se falsifica el origen ni se envían mensajes NTP de control.

### Fases y tiempos

| Fase | Qué hace netlab | Rápido | Completo |
|---|---|---|---|
| 1 Línea base | 5 consultas A benignas de `analyst`; el resolver ya amplifica | 0,00–0,80 s | igual |
| 2 Evento | `gen` envía consultas TXT con origen `analyst`, a 20/s | 40, 1,25–3,20 s | 80, 1,19–5,14 s |
| 3 Mitigación | `nft`: 5 consultas/s (ráfaga 5) en UDP/53; 60 consultas a 40/s con `dns.id >= 0xf000` | 3,59–5,06 s | 5,36–6,83 s |
| 4 NTP línea base | 5 consultas cliente-servidor a 2/s | 10 datagramas | 10 datagramas |
| 5 NTP carga normal | 20 consultas estándar a 10/s | 40 datagramas | 40 datagramas |
| 6 NTP limitación | 40 consultas a 20/s; `nft` acepta hasta 5/s con ráfaga de 5 | 40 solicitudes + respuestas aceptadas | 40 solicitudes + respuestas aceptadas |
| 7 NTP recuperación | Se retira el límite; 5 consultas estándar a 2/s | 10 datagramas | 10 datagramas |
| 8 NTP verificación | Conteos, correlación y bytes capturados | Sin tráfico nuevo | — |

### Componentes comunes en Wireshark

Usa `udp.port==53` para DNS, `udp.port==123` para NTP o
`udp.port==53 || udp.port==123` para mostrar ambos en el modo combinado.
ARP es común porque resuelve las direcciones de los nodos. Conteos ARP: 4 en la
captura NTP-only actual y 6 en la corrida DNS+NTP.

| ID | Componente | Filtro de aislamiento | Paquetes (NTP-only actual / DNS+NTP) | Campos exactos |
|---|---|---|---|---|
| C6.1 | ARP (DNS y NTP) | `arp` | 4 / 6 | 42 B. Resolución de direcciones entre `analyst`, `gen` y `dns` antes del tráfico de aplicación |

### Componentes DNS en Wireshark

Estos filtros aíslan consultas y respuestas DNS del escenario. Los conteos de
esta tabla corresponden a las corridas `--protocol both` rápida/completa; el PCAP
guardado actualmente es NTP-only y no contiene estos paquetes.

| ID | Componente | Filtro de aislamiento | Paquetes (rápido / completo) | Campos exactos |
|---|---|---|---|---|
| C6.2 | Consulta A benigna | `eth.src==02:aa:00:00:00:0a and dns.flags.response==0 and !icmp` | 5 / 5 | Eth `analyst→dns` (MAC **propia** de `analyst`) · IP .10 → .53 · DNS `0x0100` · tipo A · 76–81 B · `dns.id` < 0x8000 (el primero `0x0bb9`) |
| C6.3 | Respuesta benigna ya amplificada | `udp.srcport==53 and dns.qry.type==1 and !icmp` | 5 / 5 | Eth `dns→analyst` · flags `0x8400` · 7 respuestas (1 A y 6 TXT de relleno) · 1 370–1 375 B. El resolver amplifica **todo**, incluso lo legítimo |
| C6.4 | **Consulta falsificada** | `eth.src==02:aa:00:00:00:64 and udp.dstport==53` | 100 / 140 | Eth **`gen→dns`** · IP **192.168.50.10** → 192.168.50.53 · TTL 64 · ID `0x0000` · DF · UDP puerto origen aleatorio (1053–64300) → 53 · UDP longitud 43 · DNS `0x0100` · TXT `demo.lab.internal` · 77 B. Determinista: la primera sale del puerto 53016 con `dns.id` `0x4972` (evento) y `0xf000` (mitigación) |
| C6.5 | Evento: consultas falsificadas | `eth.src==02:aa:00:00:00:64 and udp.dstport==53 and dns.id<0x8000` | 40 / 80 | Subconjunto de C6.4: `dns.id` aleatorio < 0x8000, a 20/s |
| C6.6 | Mitigación: consultas falsificadas | `eth.src==02:aa:00:00:00:64 and udp.dstport==53 and dns.id>=0xf000` | 60 / 60 | Subconjunto de C6.4: `dns.id` de `0xf000` a `0xf03b`, a 40/s |
| C6.7 | **Respuesta amplificada** | `eth.src==02:aa:00:00:00:35 and udp.srcport==53 and dns.qry.type==16 and !icmp` | 52 / 92 | Eth **`dns→analyst`** · IP 192.168.50.53 → 192.168.50.10 · UDP 53 → puerto aleatorio · UDP longitud 1349 · flags `0x8400` · 7 respuestas (1 TXT `lab-demo-record` y 6 TXT de 200 B) · 1 383 B. 52 = 40 + 12; 92 = 80 + 12 |
| C6.8 | Respuestas bajo la mitigación | `udp.srcport==53 and dns.id>=0xf000 and !icmp` | 12 / 12 | Subconjunto de C6.7: de 60 solicitudes solo 12 reciben respuesta |
| C6.9 | ICMP *Port unreachable* de la víctima | `icmp.type==3 and icmp.code==3` | 9 / 11 | Eth `analyst→dns` · IP .10 → .53 · sin DF · 590 B. Dentro va la respuesta DNS original completa (Wireshark muestra `icmp → dns`). Patrón medido: 6 en el primer segundo y ≈ 1/s después |
| C6.10 | Consultas sin respuesta | `dns.flags.response==0 and !dns.response_in` | 48 / 48 | Todas de la ráfaga bajo el límite (60 − 12). En `tshark` añade `-2` |

### Componentes NTP en Wireshark

La captura NTP-only actual contiene 114 paquetes NTP. Cada etapa usa un puerto de
origen exclusivo; los filtros incluyen solicitudes y respuestas:

| ID | Componente | Filtro de aislamiento | Paquetes (captura NTP-only actual) | Campos exactos |
|---|---|---|---|---|
| C6.11 | NTP línea base | `udp.port==123 && (udp.srcport==51231 || udp.dstport==51231)` | 10 | 5 solicitudes y 5 respuestas correlacionadas; payload 48 B |
| C6.12 | NTP carga normal | `udp.port==123 && (udp.srcport==51232 || udp.dstport==51232)` | 40 | 20 solicitudes y 20 respuestas; 10/s; payload 48 B |
| C6.13 | NTP bajo límite de tasa | `udp.port==123 && (udp.srcport==51233 || udp.dstport==51233)` | 54 | 40 solicitudes a 20/s y 14 respuestas aceptadas con límite 5/s (ráfaga 5); 26 descartadas |
| C6.14 | NTP recuperación | `udp.port==123 && (udp.srcport==51234 || udp.dstport==51234)` | 10 | Se retira el límite; 5 solicitudes y 5 respuestas correlacionadas |
| C6.15 | NTP completo | `udp.port==123` | 114 | 70 solicitudes y 44 respuestas; 3 360 / 2 112 B de payload; factor agregado 0,63× por la limitación |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado (rápido / completo) |
|---|---|---|
| Gran volumen de respuestas | *I/O Graphs* con `udp.srcport==53 and !icmp`, paquetes y bytes | 20 respuestas/s de 1 383 B ≈ 27,7 kB/s frente a ≈ 1,5 kB/s de solicitudes |
| Asimetría petición/respuesta | Longitudes `frame.len` de una pareja | 77 B → 1 383 B: **17,96 por intercambio**. La ficha da 9,74× / 12,01× porque divide *todos* los bytes de respuesta entre *todos* los de solicitud, incluidas las que el límite descartó |
| Destinos no relacionados con solicitudes | `eth.src==02:aa:00:00:00:64 and ip.src==192.168.50.10` | 100 / 140 consultas con IP de la víctima y MAC de `gen`. Equivalente genérico: `ip.src==192.168.50.10 and eth.src!=02:aa:00:00:00:0a` |
| Puertos inesperados | `icmp.type==3 and icmp.code==3` | 9 / 11: la víctima no tiene socket en esos puertos efímeros |
| Víctima concentrada | *Statistics → Conversations → IPv4* | Todas las respuestas hacia 192.168.50.10 desde un único reflector, 192.168.50.53 |
| Efecto de la mitigación | `dns.id >= 0xf000` | 60 solicitudes, 12 respuestas y 48 sin respuesta |
| Fases NTP y control de tasa | *I/O Graphs* con `udp.port==123`; para aislar etapas usa `udp.srcport` 51231–51234 | Baseline 5/5, carga 20/20, limitación 40/14 y recuperación 5/5; payload NTP de 48 B |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-06-VIVO` · `evidencias_vivo/caso6/caso6_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-08 18:59:19.792 a 18:59:28.268 (UTC−05:00) |
| Origen/destino | Solicitudes NTP estándar: `analyst` 192.168.50.10:51231–51234 → `dns` 192.168.50.53:123/UDP. Respuestas correlacionadas: 192.168.50.53:123 → 192.168.50.10 |
| Observación | En esta captura NTP-only: 70 solicitudes de 48 B y 44 respuestas de 48 B; la fase limitada descarta 26 solicitudes. No hay paquetes DNS ni alerta de reflexión |
| Hipótesis | Intercambio NTP cliente-servidor normal con una mitigación local de tasa; no hay suplantación ni amplificación |
| Validación | Filtros C6.11–C6.15; *Conversations → IPv4*. Baseline/carga/recuperación 1:1 y menos respuestas durante el límite |
| Severidad | Sin alerta de reflexión en la captura NTP-only |
| Acción | Mantener el límite de tasa según política y revisar DNS por separado con `--protocol dns` o en modo combinado `--protocol both` |
| Integridad | `caso6_captura.pcap`, 12 340 B, SHA-256 `94fbb722…f065cc3ddb` (completo en el Anexo A) |

Para obtener las capturas de pantalla DNS y NTP juntas, vuelve a ejecutar el modo
combinado; `netlab` reemplazará la evidencia NTP-only actual.

### Capturas de pantalla para la entrega

1. Lista DNS con `eth.src==02:aa:00:00:00:64 and ip.src==192.168.50.10`, columnas MAC e IP origen.
2. *I/O Graphs* DNS en paquetes y en bytes: solicitudes frente a respuestas (la «gráfica de
   paquetes/bytes por segundo»).
3. Detalle de una respuesta amplificada (1 383 B, 7 respuestas) junto a la consulta de 77 B.
4. Un ICMP *Port unreachable* con el DNS original dentro.
5. Flujo NTP con `udp.port==123`; repite la vista con los puertos de etapa 51231, 51232, 51233
   y 51234 para mostrar baseline, carga, limitación y recuperación.

**Regla de detección de netlab (LAB-06):** factor de amplificación ≥ 2, ≥ 60 % de las respuestas
hacia un mismo destino y al menos 10 respuestas.

### Lo que NO prueba

- Wireshark **empareja** cada solicitud falsificada con su respuesta (*Response In*) como si
  fuera legítima. La evidencia del *spoofing* es la MAC, no el emparejamiento.
- Los filtros `udp.srcport==53`, `dns`, `dns.id`, `ip.dst==192.168.50.10` también coinciden con
  los ICMP de error (llevan la respuesta original dentro). Añade `and !icmp`.
- Es una reflexión simulada entre dos nodos del laboratorio: no evalúa el filtrado del proveedor
  ni un reflector abierto real.

---

## Caso 7 — ICMP atípico

**Situación (guía):** tasa de ICMP mayor de lo habitual o paquetes con tamaños y patrones
repetitivos. **Qué hace netlab:** un `ping -c 4` de diagnóstico; una ráfaga de Echo Request de
1 472 B de `gen` a `web` a 7,5/s con un único byte repetido (= seq mod 256, entropía 0); `nft`
limita a 3 Echo Request/s (ráfaga 3) y se repite la ráfaga a 20/s con otro `icmp.ident`; por
último, un `ping` de verificación.

### Ejecutar

```bash
bin/netlab run caso7 --quick --wireshark
bin/netlab run caso7                              # completo (45 Echo Request de evento)
bin/netlab run caso7 --quick --variant tunnel     # contraste: payload de alta entropía
wireshark -r evidencias/caso7_icmp_lab.pcap       # PCAP didáctico del informe (Anexo C)
```

Duración medida: 11,2 s (rápido) · 16,0 s (completo) · 12,6 s (`tunnel`). Captura: 79 / 145 paquetes.

### Fases y tiempos

| Fase | Qué hace netlab | Rápido | Completo |
|---|---|---|---|
| 1 Línea base | `ping -c 4 -i 0.3` de `gen` a `web` | 0,00–≈ 1 s: 4 + 4 | igual |
| 2 Evento | `icmp_gen` en modo `flood`, 7,5/s, `icmp.ident` 0x1337 | 12 Echo Request, 1,11–2,58 s | 45, 1,09–6,96 s |
| 3 Mitigación | `nft`: 3 Echo Request/s (ráfaga 3); 30 solicitudes a 20/s con `icmp.ident` 0x1338 | 2,86–4,31 s | 7,31–8,76 s |
| 4 Verificación | Espera 1,2 s y `ping -c 3 -i 0.4` | ≈ 5,0–6,4 s: 3 + 3 | ≈ 10,0–10,8 s |

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes (rápido / completo) | Campos exactos |
|---|---|---|---|---|
| C7.1 | ARP | `arp` | 4 / 4 | 42 B. `gen` pregunta por .20 (0,00 s) y `web` por .100 (tras el ping lento, ≈ 5 s / ≈ 10 s) |
| C7.2 | Ping de diagnóstico (solicitud) | `icmp.type==8 and frame.len==98` | 7 / 7 | Eth `gen→web` · IP .100 → .20 · TTL 64 · DF · ID variable · tipo 8, código 0 · `icmp.ident` aleatorio (uno por `ping`, p. ej. 0xfc63) · seq 1–4 y 1–3 · 98 B. Wireshark reconoce la marca de tiempo de `ping`: *Data (40 bytes)* |
| C7.3 | Ping de diagnóstico (respuesta) | `icmp.type==0 and frame.len==98` | 7 / 7 | Eth `web→gen` · TTL 64 · **sin DF** · ID variable · 98 B |
| C7.4 | Ráfaga del evento (solicitud) | `icmp.ident==0x1337 and icmp.type==8` | 12 / 45 | Eth `gen→web` · IP .100 → .20 · TTL 64 · ID `0x0000` · DF · tipo 8, código 0 · ident 0x1337 (4919) · seq 0 a N−1 · 1 514 B (IP 1 500, datos **1 472**) · payload = un solo byte igual a seq mod 256 (seq 0 → `00`×1472; seq 11 → `0b`×1472). Info: `Echo (ping) request id=0x1337, seq=0/0, ttl=64`. Sin fragmentación |
| C7.5 | Ráfaga del evento (respuesta) | `icmp.ident==0x1337 and icmp.type==0` | 12 / 45 | Eth `web→gen` · 1 514 B · sin DF · ID variable. El kernel de `web` contesta todas: a diferencia del PCAP didáctico, aquí sí hay respuestas |
| C7.6 | Ráfaga bajo mitigación (solicitud) | `icmp.ident==0x1338 and icmp.type==8` | 30 / 30 | Igual que C7.4 con ident 0x1338 (4920), seq 0–29, a 20/s |
| C7.7 | Ráfaga bajo mitigación (respuesta) | `icmp.ident==0x1338 and icmp.type==0` | 7 / 7 | Solo 7 de 30: la ráfaga de 3 y ≈ 3/s |
| C7.8 | Solicitudes sin respuesta | `icmp.type==8 and icmp.ident==0x1338 and !icmp.resp_in` | 23 / 23 | Descartadas en silencio por `nft`: no hay ICMP de error. En `tshark` añade `-2` |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado (rápido / completo) |
|---|---|---|
| Línea base de ping legítimo | C7.2 y C7.3 | 7 + 7 paquetes de 98 B, un ping cada 0,3–0,4 s |
| Ráfagas de echo request/reply | `icmp.ident==0x1337`, `icmp.ident==0x1338`; *I/O Graphs* a 1 s | 7,5/s (intervalo medio 133 ms) y 20/s |
| Longitudes inusuales | `icmp.type==8 and data.len>100` | 42 / 75 paquetes, todos de 1 514 B. Tabla de tamaños: `tshark -r … -Y 'icmp.type==8' -T fields -e frame.len \| sort -n \| uniq -c` → 7 × 98 y 42 × 1514 (rápido) |
| Periodicidad repetitiva | Columna *Delta time displayed* con `icmp.ident==0x1337 and icmp.type==8` | ≈ 0,133 s entre solicitudes |
| Payload repetitivo | Panel de bytes de un paquete grande; `icmp.type==8 and icmp.seq==5 and data.data[0:4]==05:05:05:05` | `05 05 05 …` (2 coincidencias, una por ráfaga). Entropía 0,00 bits/byte, patrón byte = seq mod 256 en 42 de 42 / 75 de 75 (medido por netlab) |
| Volumen no explicado por diagnóstico | *Statistics → Conversations → IPv4* | Un solo par, `gen` ↔ `web`: 49 solicitudes y 26 respuestas / 82 y 59 |
| Efecto de la mitigación | C7.6–C7.8 y el ping final | 30 solicitudes → 7 respuestas; 23 sin respuesta; el ping de verificación responde 3 de 3 |

**Variante `tunnel`** (comprobada): las solicitudes llevan datos aleatorios de tamaño variable.
En el evento `data.len` va de 638 a 1 452 B (de 422 a 1 452 B contando la ráfaga de mitigación) y
`icmp.ident==0x1337 and icmp.type==8 and data.len==1472` ya no coincide con ninguna. La entropía
medida va de 7,5 a 7,9 bits/byte (netlab: media 7,85 sobre los paquetes de 1 000 B o más) y el
patrón byte = seq mod 256 se cumple en 0 de 21.

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-07-VIVO` · `evidencias_vivo/caso7/caso7_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:47:22.863 a 17:47:28.982 (UTC−05:00) |
| Origen/destino | 192.168.50.100 (`02:aa:00:00:00:64`) → 192.168.50.20 (`02:aa:00:00:00:14`), ICMP |
| Observación | 49 Echo Request y 26 Echo Reply. 7 de 98 B (ping) y 42 de 1 514 B con 1 472 B de datos de un solo byte repetido. 12 solicitudes a 7,5/s y 30 a 20/s. Con el límite, 7 respuestas a 30 solicitudes; el ping posterior responde 3 de 3 |
| Hipótesis | Inundación o prueba de carga unidireccional (entropía 0); un túnel mostraría datos de alta entropía y tamaño variable (variante `tunnel`). Alternativas benignas: diagnóstico intensivo, monitorización, descubrimiento de MTU |
| Validación | Filtros C7.2–C7.8 y `data.data[0:4]`; *Conversations → IPv4*. Resultado en «Qué revisar» |
| Severidad | Media (ficha): anomalía de volumen, no necesariamente ataque |
| Acción | Permitir solo el ICMP necesario y aplicar límites proporcionados (`nft` de 3/s verificado); monitorizar sin bloquear el diagnóstico. Responsable: ________ |
| Integridad | `caso7_captura.pcap`, 95 182 B, SHA-256 `fc8965e3…d5a3` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. «Dashboard por IP»: *Conversations → IPv4* y *Endpoints → IPv4*.
2. «Filtro aplicado»: lista con `icmp.type==8 and data.len>100` y columnas `icmp.ident`, `icmp.seq` y *Length*.
3. «Tabla de tamaños/frecuencias»: la salida de `uniq -c` de arriba y *I/O Graphs* a 1 s.
4. Panel de bytes de un Echo Request de 1 514 B (el patrón repetido).

**Propuesta de regla** (la que aplica el caso, en `lab-web`):

```bash
nft add rule inet lab input icmp type echo-request limit rate 3/second burst 3 packets accept
nft add rule inet lab input icmp type echo-request drop
```

**Regla de detección de netlab (LAB-07):** carga de 1 000 B o más y más de 300 Echo Request/min
(o más de 100 en total); entropía > 4,0 bits/byte se interpreta como túnel.

### Lo que NO prueba

- Un volumen alto de ICMP no prueba un ataque: lo explican el diagnóstico intensivo o el
  descubrimiento de MTU. La entropía y el patrón solo descartan el túnel en *esta* captura.
- Bloquear todo ICMP rompería el diagnóstico y la señalización de errores (PMTUD); por eso se
  limita la tasa y no se prohíbe.
- Un filtro como `icmp.type==8` (el del panel de netlab) también coincide con los 7 pings de
  diagnóstico (49 en total); usa `data.len>100`.

---

## Caso 8 — Escaneo de puertos

**Situación (guía):** los registros muestran intentos secuenciales contra varios puertos o
servicios no habituales. **Qué hace netlab:** `web` expone 7 puertos con banner (21, 22, 80, 443,
3306, 8080, 8443). `gen` los barre con SYN en orden ascendente, `nft` bloquea 192.168.50.100 en
`web` y `gen` repite un barrido corto con ventana TCP 2048 para comprobar el bloqueo.

### Ejecutar

```bash
bin/netlab run caso8 --quick --wireshark
bin/netlab run caso8                              # completo (1 027 puertos)
wireshark -r evidencias/caso8_portscan_lab.pcap   # PCAP didáctico del informe (Anexo C)
```

Duración medida: 8,4 s (rápido) · 8,5 s (completo). Captura: 667 / 2 113 paquetes.

### Fases y tiempos

| Fase | Qué hace netlab | Rápido | Completo |
|---|---|---|---|
| 1 Línea base | `web` expone sus servicios | Sin tráfico | — |
| 2 Evento | Barrido SYN a 800 pps, puertos ascendentes (`gen` → `web`) | 304 SYN, 0,00–0,38 s | 1 027 SYN, 0,00–1,28 s |
| 3 Mitigación | `nft add rule … ip saddr 192.168.50.100 drop` en `web` | Sin tráfico | — |
| 4 Verificación | Re-escaneo de los puertos 1–50 a 500 pps, ventana 2048, semilla 9 | 50 SYN, 0,50–0,60 s | 50 SYN, 1,50–1,59 s |

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes (rápido / completo) | Campos exactos |
|---|---|---|---|---|
| C8.1 | ARP | `arp` | 2 / 2 | 42 B. `gen` pregunta por .20 y `web` responde (0,00 s) |
| C8.2 | SYN de barrido | `tcp.flags==0x002 and tcp.window_size_value==1024` | 304 / 1 027 | Eth `gen→web` · IP .100 → .20 · TTL 64 · ID `0x0000` · DF · TCP puerto origen aleatorio 40000–60000 → destino **ascendente** 1…300 y luego 443, 3306, 8080, 8443 (rápido) / 1…1024 y luego 3306, 8080, 8443 (completo) · SYN `0x002` · ventana **1024** · **sin opciones** (20 B) · 54 B · ≈ 1,25 ms entre paquetes. Primero: destino 1, origen 47428, `tcp.seq_raw` 1590906853 |
| C8.3 | RST/ACK (puerto cerrado) | `tcp.flags==0x014` | 297 / 1 020 | Eth `web→gen` · ID `0x0000` · ventana 0 · ack 1 · 54 B. Uno por SYN a un puerto cerrado |
| C8.4 | SYN/ACK (puerto abierto) | `tcp.flags==0x012` | 7 / 7 | Orígenes 21, 22, 80, 443, 3306, 8080 y 8443 · ventana 64240 · única opción MSS 1460 (24 B) · 58 B. Info: `21 → 52360 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460` |
| C8.5 | RST del escáner | `ip.src==192.168.50.100 and tcp.flags==0x004` | 7 / 7 | Eth `gen→web` · ventana 0 · 54 B. El kernel de `gen` no tiene socket y reinicia cada SYN/ACK: escaneo *half-open* |
| C8.6 | SYN de re-escaneo bajo bloqueo | `tcp.flags==0x002 and tcp.window_size_value==2048` | 50 / 50 | Igual que C8.2 pero ventana **2048**, destino 1…50, 500 pps y semilla 9 (primero: destino 1, origen 55171). **Ninguno recibe respuesta** |
| C8.7 | Ausentes: banners y datos | `tcp.len>0` | 0 / 0 | No se completa ninguna conexión: no hay banners en la captura |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado (rápido / completo) |
|---|---|---|
| Conexiones a muchos puertos en poco tiempo | *Conversations → TCP* con `tcp.window_size_value==1024` | 304 / 1 027 conversaciones de `gen` a `web` en 0,38 s / 1,28 s |
| Orden y regularidad | Columna de puerto destino por número de paquete | Ascendente, sin inversiones, ≈ 1,25 ms entre SYN |
| Intentos a servicios inexistentes | `tcp.flags==0x014` | 297 / 1 020 RST/ACK |
| Lista de exposición de los servicios propios | `tcp.flags==0x012`, columna `tcp.srcport` | 21, 22, 80, 443, 3306, 8080, 8443 |
| Consultas de banner o versión | `tcp.len>0` | 0: es un barrido SYN; solo completar la conexión revelaría el banner |
| Bloqueo temporal | *Conversations → TCP* con `tcp.window_size_value==2048` | 50 conversaciones con 1 paquete de ida y 0 de vuelta |
| Atribución | Columna `eth.src` | `02:aa:00:00:00:64` (`gen`, puerto `v-gen`): la MAC confirma el equipo más allá de la IP |

**Destinos únicos por origen** (guía: «contar destinos/puertos únicos por origen y periodo»):

```bash
tshark -r evidencias_vivo/caso8/caso8_captura.pcap -Y 'tcp.flags==0x002' -T fields -e ip.src -e tcp.dstport \
  | sort -u | awk '{n[$1]++} END{for (s in n) print s, n[s]}'
# rápido: 192.168.50.100 304      completo: 192.168.50.100 1027
```

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-08-VIVO` · `evidencias_vivo/caso8/caso8_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:47:43.055 a 17:47:43.654 (UTC−05:00) |
| Origen/destino | 192.168.50.100 (`02:aa:00:00:00:64`) → 192.168.50.20 (`02:aa:00:00:00:14`), TCP 1–300, 443, 3306, 8080, 8443 |
| Observación | 354 SYN a 304 puertos distintos en 0,6 s; 297 RST/ACK; 7 SYN/ACK (21, 22, 80, 443, 3306, 8080, 8443); 7 RST del escáner; 0 bytes de datos. Tras el bloqueo, 50 SYN sin respuesta |
| Hipótesis | Barrido con herramienta automática (orden ascendente, intervalo regular, huella fija). Alternativas benignas: escáner de vulnerabilidades autorizado o monitor de disponibilidad |
| Validación | Filtros C8.2–C8.6; *Conversations → TCP* (50 conversaciones sin respuesta); comando de destinos únicos |
| Severidad | Media (ficha): reconocimiento sin explotación observada |
| Acción | Reducir la superficie, filtrar por necesidad, alertar ante patrones repetidos y bloquear temporalmente con revisión humana (`ip saddr 192.168.50.100 drop`). Riesgo de falsos positivos: monitoreo autorizado (lista blanca por origen y ventana horaria). Responsable: ________ |
| Integridad | `caso8_captura.pcap`, 46 718 B, SHA-256 `842fed88…1112` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. Lista con `tcp.flags==0x002 and tcp.window_size_value==1024` (puertos ascendentes y ventana fija).
2. *Statistics → Conversations → TCP* con `tcp.window_size_value==2048` y «Limit to display filter».
3. Lista con `tcp.flags==0x012`: la «lista de exposición» de 7 puertos.
4. Texto de la regla `nft` y de la regla de detección.

**Regla de detección de netlab (LAB-08):** un origen que contacta 20 o más puertos distintos.

### Lo que NO prueba

- Atribuir un escaneo a una sola IP tiene límites: la IP puede estar falsificada, ser un proxy o
  un escáner compartido. Aquí la MAC y el puerto del conmutador lo confirman, solo dentro del laboratorio.
- La ficha de netlab rotula «RST/ACK (cerrado): 304», pero cuenta **todos** los RST: 297
  RST/ACK del servidor y 7 RST del escáner. En Wireshark, `tcp.flags==0x014` → 297.
- La ficha dice «Orden: no secuencial» porque el re-escaneo (puertos 1–50) vuelve a empezar;
  en el barrido principal (`tcp.window_size_value==1024`) el orden es ascendente.
- La regla no distingue un escáner autorizado de uno hostil.

---

## Caso 9 — Correlación SIEM

**Situación (guía):** el centro de monitoreo recibe múltiples alertas que deben agruparse y
priorizarse. **Qué hace netlab:** `gen` escanea `web` (como en el Caso 8) y después le envía una
ráfaga ICMP de 1 472 B (como en el Caso 7). Los detectores LAB-08 y LAB-07 corren sobre la misma
captura, el escenario añade una señal «firewall» y el *pipeline* las agrupa en un incidente.
**En Wireshark solo se ven las dos primeras señales.**

### Ejecutar

```bash
bin/netlab run caso9 --quick --wireshark       # rápido y completo dan el mismo tráfico
```

Duración medida: 11,2 s (rápido) · 10,3 s (completo). Captura: 654 paquetes.

### Fases y tiempos

| Fase | Qué hace netlab | En la captura |
|---|---|---|
| 1 Reconocimiento | Barrido SYN a 303 puertos (1–300, 3306, 8080, 8443), 800 pps | 0,00–0,38 s |
| 2 Inundación | 20 Echo Request de 1 472 B a 7,5/s | 0,67–3,20 s (completo: 0,60–3,13 s) |
| 3 Correlación | Detectores, deduplicación, agrupación y score | Sin tráfico |

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| C9.1 | ARP | `arp` | 2 | 42 B. `gen` pregunta por .20 y `web` responde |
| C9.2 | SYN de barrido | `tcp.flags==0x002 and tcp.window_size_value==1024` | 303 | Igual que C8.2: destinos 1…300, 3306, 8080 y 8443 (443 no se sondea). Primero: destino 1, origen 47428 |
| C9.3 | RST/ACK | `tcp.flags==0x014` | 297 | Igual que C8.3 |
| C9.4 | SYN/ACK | `tcp.flags==0x012` | 6 | Orígenes 21, 22, 80, 3306, 8080 y 8443 |
| C9.5 | RST del escáner | `ip.src==192.168.50.100 and tcp.flags==0x004` | 6 | Uno por SYN/ACK |
| C9.6 | Echo Request | `icmp.type==8` | 20 | Igual que C7.4: ident 0x1337, seq 0–19, 1 514 B, byte único = seq mod 256, ID `0x0000`, DF |
| C9.7 | Echo Reply | `icmp.type==0` | 20 | Igual que C7.5 |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado |
|---|---|---|
| Alertas correlacionadas por host y tiempo | `ip.src==192.168.50.100`; *Conversations → IPv4* | 329 paquetes del mismo origen hacia el mismo destino: 309 TCP (0,00–0,38 s) y 20 ICMP (0,67–3,20 s) |
| Señal 1 (LAB-08) | C9.2 | 303 puertos distintos desde un origen (umbral: 20) |
| Señal 2 (LAB-07) | C9.6 | 20 Echo Request de 1 472 B (umbral: carga ≥ 1 000 B y más de 300/min) |
| Señal 3 (firewall) | — | **Sin paquetes que la respalden.** Es una señal fija que añade el escenario («conexiones nuevas fuera de la línea base») |
| Puntuación explicable | `caso9_ficha.md` | 40·(4/5) + 30·(4/5) + 30·min(2/3, 1) = 32 + 24 + 20 = **76 (Alto)**: severidad máxima 4/5, criticidad de `web` 4/5, 2 fuentes distintas |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-09-VIVO` · `evidencias_vivo/caso9/caso9_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:48:55.068 a 17:48:58.129 (UTC−05:00) |
| Origen/destino | Atacante 192.168.50.100 (`02:aa:00:00:00:64`) → activo 192.168.50.20 (`02:aa:00:00:00:14`) |
| Observación | 303 SYN a 303 puertos en 0,38 s y, 0,3 s después, 20 Echo Request de 1 472 B a 7,5/s, del mismo origen al mismo destino |
| Hipótesis | Reconocimiento seguido de inundación desde un host contra un activo crítico. Alternativas benignas: escáner autorizado no registrado, prueba de carga, reglas ruidosas |
| Validación | Filtros C9.2 y C9.6; *Conversations → IPv4*; ficha: 3 señales → 1 incidente con score 76 |
| Severidad | Alta en el activo crítico (ficha); revisión humana antes de contener |
| Acción | Escalar a revisión humana; identificar el host por MAC y puerto del conmutador; nunca bloqueo automático. Responsable: ________ |
| Integridad | `caso9_captura.pcap`, 104 204 B, SHA-256 `70cb59c2…57d1` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. *Conversations → IPv4* (`gen` → `web`, 329 paquetes) y *I/O Graphs* con dos líneas
   (`tcp.flags==0x002` e `icmp.type==8`) que muestran la secuencia reconocimiento → inundación.
2. La ficha `caso9_ficha.md` con los factores del score.
3. Diagrama del *pipeline* (no es de Wireshark; sale de `docs/casos/caso9_siem.md`).

### Lo que NO prueba

- La guía pide «señales convergentes en varias fuentes». Aquí la tercera es sintética. Para el
  entregable usa registros reales (Zeek, Suricata y Wazuh no están instalados) o declara que la
  fuente es simulada.
- El score es explicable pero depende de criticidades fijas definidas en el código
  (`ASSET_CRITICALITY`: `web` = 4).
- El «LLM» de la guía es aquí una plantilla determinista: no se envía nada a servicios externos.

---

## Caso 10 — XMPP y TLS

**Situación (guía):** se investiga si la comunicación entre clientes y servidor de mensajería está
correctamente protegida. **Qué hace netlab:** `xmpp` ejecuta un servidor TLS propio en el 5222, con
dos perfiles: `vulnerable` (por defecto: certificado autofirmado y vencido, TLS 1.0 en adelante) y
`hardened` (certificado vigente firmado por una CA de laboratorio y TLS 1.2 o superior).
`analyst` hace 4 conexiones con `openssl s_client` (TLS 1.3 dos veces, TLS 1.2 y TLS 1.1) y luego
el auditor `tls_audit` abre 2 más (lectura del certificado y prueba de TLS antiguo).

### Ejecutar

```bash
bin/netlab run caso10 --quick --wireshark                       # perfil vulnerable
bin/netlab run caso10 --quick --variant hardened --wireshark    # perfil endurecido
wireshark -r evidencias_vivo/caso10/caso10_captura.pcap -d tcp.port==5222,tls   # imprescindible: §3.4
```

Duración medida: 9,1 s (rápido) · 8,5 s (completo) · 8,7 s (`hardened`). Captura: de 72 a 77
paquetes según la corrida (73 en la rápida y 72 en la completa de la medición; 77 en la del
repositorio): el cierre TCP varía.
**Sin la regla *Decode As* (§3.4), Wireshark no muestra TLS y todos los filtros `tls.*` devuelven 0.**

### Sesiones TCP (en orden; `tcp.stream` 0 a 5)

| Sesión | Quién | Qué pide | Resultado en el perfil `vulnerable` | t (s) |
|---|---|---|---|---|
| 0 y 1 | `openssl s_client -brief` | TLS por defecto | TLS 1.3, `TLS_AES_256_GCM_SHA384` (0x1302), certificado cifrado | 0,00 y 0,29 |
| 2 | `openssl s_client -tls1_2` | TLS 1.2 | TLS 1.2, `ECDHE-RSA-AES256-GCM-SHA384` (0xc030), **certificado en claro** | 0,60 |
| 3 | `openssl s_client -tls1_1 -cipher ALL:@SECLEVEL=0` | TLS 1.1 | **Aceptado**: TLS 1.1, `ECDHE-RSA-AES256-SHA` (0xc014), certificado en claro | 0,90 |
| 4 | `tls_audit` (lectura del certificado) | TLS por defecto | TLS 1.3, certificado cifrado | 1,48 |
| 5 | `tls_audit` (prueba de TLS antiguo) | TLS 1.0 a 1.1 | **Aceptado**: TLS 1.1, certificado en claro | 1,49 |

### Componentes en Wireshark (con *Decode As* TLS en 5222)

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| C10.1 | ARP | `arp` | 2 | 42 B. `analyst` pregunta por .30 y `xmpp` responde (0,00 s) |
| C10.2 | SYN | `ip.src==192.168.50.10 and tcp.dstport==5222 and tcp.flags==0x002` | 6 | Eth `analyst→xmpp` · TCP puerto efímero → 5222 · ventana 64240 · opciones (40 B) · 74 B. Los SYN/ACK (`tcp.flags==0x012`): ventana 65160, 74 B |
| C10.3 | ClientHello TLS 1.3 | `tls.handshake.type==1 and tls.handshake.extensions.supported_version==0x0304` | 3 | Sesiones 0, 1 y 4. Registro `0x0301`, versión `0x0303` y `supported_versions` incluye `0x0304`. 288 B de registro (`openssl`) y 512 B (auditor) |
| C10.4 | ClientHello TLS 1.2 forzado | `tls.handshake.type==1 and tls.handshake.version==0x0303 and !tls.handshake.extensions.supported_version` | 1 | Sesión 2: sin `supported_versions` |
| C10.5 | ClientHello TLS 1.1 | `tls.handshake.type==1 and tls.handshake.version==0x0302` | 2 | Sesiones 3 y 5: versión `0x0302` |
| C10.6 | ServerHello TLS 1.3 | `tls.handshake.type==2 and tls.handshake.extensions.supported_version==0x0304` | 3 | Suite `0x1302`. Desde aquí todo va cifrado (el `Certificate` no se ve) |
| C10.7 | ServerHello TLS 1.2 | `tls.handshake.type==2 and tls.handshake.version==0x0303 and !tls.handshake.extensions.supported_version` | 1 | Suite `0xc030`. Le siguen `Certificate`, `ServerKeyExchange` y `ServerHelloDone` |
| C10.8 | ServerHello TLS 1.1 | `tls.handshake.type==2 and tls.handshake.version==0x0302` | 2 | Suite `0xc014`: el servidor **acepta** una versión obsoleta |
| C10.9 | Certificate en claro | `tls.handshake.type==11` | 3 | Sesiones 2, 3 y 5. Certificado de 702 B, `sha256WithRSAEncryption`, RSA de 2048 bits, `issuer` = `subject` = `CN=lab.internal`; `notBefore` = fecha de la corrida − 800 días y `notAfter` = fecha − 365 días (en la medición: 2024-09-27 y 2025-12-06, UTC): **vencido y autofirmado** |
| C10.10 | Datos de aplicación cifrados | `tls.app_data` | 14 | Contenido protegido: `frame contains "stream:features"` → 0 |

### Qué revisar

| Indicador de la guía | Dónde mirarlo | Valor esperado |
|---|---|---|
| Certificado vencido o no confiable | `tls.handshake.type==11` → detalle *Certificate → validity*; `x509af.utcTime` | `notAfter` anterior a la fecha de captura e `issuer` = `subject`: vencido y autofirmado. Solo se ve en 3 de las 6 sesiones |
| Negociación insegura | C10.8 | TLS 1.1 aceptado dos veces (`ServerHello 0x0302`). En `hardened`: 0 `ServerHello` 0x0302 y 2 alertas fatales `protocol_version` (descripción 70) |
| Contenido no legible | `frame contains "stream:features"` y `tls.app_data` | 0 coincidencias y 14 tramas cifradas |
| TLS 1.3 oculta el certificado | `tls.handshake.type==11` | Solo en las 3 sesiones de TLS 1.2 o 1.1; en las 3 de TLS 1.3 el certificado viaja cifrado |
| Servicios de administración expuestos | `tcp and !tcp.port==5222` | 0: el único puerto en juego es el 5222 |
| Patrón de conexión | *Conversations → TCP* | 6 conexiones de 192.168.50.10 en 1,5 s: 4 de `openssl` y 2 del auditor |

**Checklist TLS** (lo que calcula `tls_audit`; es la «evidencia de configuración» de la guía):

| Comprobación | `vulnerable` | `hardened` |
|---|---|---|
| TLS ≥ 1.2 en la conexión actual | cumple | cumple |
| No acepta TLS 1.0/1.1 | **falla** | cumple |
| Certificado vigente | **falla** | cumple |
| Cadena de confianza (no autofirmado) | **falla** | cumple |
| El nombre coincide (`lab.internal`) | cumple | cumple |
| Veredicto | **FALLA** | **APROBADO** |

En `hardened` el `Certificate` del TLS 1.2 trae la cadena servidor (`CN=lab.internal`, emitido por
`CN=Lab Internal CA`) más la CA, y los dos intentos TLS 1.1 reciben una alerta fatal
`protocol_version`.

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `CASO-10-VIVO` · `evidencias_vivo/caso10/caso10_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:49:03.276 a 17:49:04.438 (UTC−05:00) |
| Origen/destino | 192.168.50.10 (`02:aa:00:00:00:0a`) → 192.168.50.30:5222/TCP (`02:aa:00:00:00:1e`) |
| Observación | 6 conexiones TLS: 3 negociadas en TLS 1.3, 1 en TLS 1.2 y 2 en TLS 1.1. 3 certificados en claro con `notAfter` anterior a la captura y emisor igual al sujeto. Ningún contenido XMPP legible |
| Hipótesis | Configuración TLS nunca endurecida (perfil `vulnerable`). Alternativas benignas: entorno de pruebas con certificado interno; compatibilidad con clientes antiguos (no la hacen segura) |
| Validación | *Decode As*; filtros C10.3–C10.10; checklist de `tls_audit`; contraste con `--variant hardened` |
| Severidad | Alta (perfil vulnerable, ficha): confidencialidad de mensajes y credenciales |
| Acción | Exigir TLS 1.2 o superior, certificado de una CA con vigencia y nombre correctos, cerrar interfaces administrativas, SCRAM; E2EE (OMEMO) según el modelo de amenaza. Verificación: `--variant hardened` da APROBADO y alerta `protocol_version`. Responsable: ________ |
| Integridad | `caso10_captura.pcap`, 17 413 B, SHA-256 `9ffd2089…5069` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. El cuadro *Decode As* con `TCP port 5222 → TLS`.
2. Lista con `tls.handshake` y columnas de versión y suite.
3. Detalle de un `Certificate` en claro: *validity* e *issuer/subject*.
4. (`hardened`) la alerta `Protocol Version (70)`.
5. «Checklist TLS»: la tabla de arriba o `bin/netlab` → `caso10_ficha.md`.

### Lo que NO prueba

- TLS protege confidencialidad, integridad y autenticación del servidor **en el tramo**. No
  protege los metadatos: IP, puertos, tamaños y tiempos son visibles aquí. Tampoco protege el
  contenido en el servidor. El cifrado de extremo a extremo es otra cosa (la guía lo pregunta).
- Un servidor XMPP real (Openfire, ejabberd) negocia con `STARTTLS`: su captura mostraría antes un
  `<stream:stream>` y un `<starttls/>` en claro y el disector `xmpp` activo. Aquí es TLS directo.
- Los `RST` o `FIN` del cierre varían en cada corrida y no son criterio.
- El certificado vencido y las versiones obsoletas son del perfil de prueba, creado a propósito.

---

## Parte II — Rastreo por consentimiento

**Qué hace netlab:** levanta el backend FastAPI de `parte2/backend` en `127.0.0.1:8000` (modo demo:
variables de Twilio vacías, SQLite nueva en un directorio temporal, sin leer `.env`), captura en
`lo` y ejecuta el cliente `netlab.tools.parte2_client` con un número ficticio
(`+57 300 123 4567`). El frontend (puerto 5500) no se arranca.

### Ejecutar

```bash
bin/netlab run parte2 --quick --wireshark
```

Duración medida: 10,7 s (rápido) · 9,4 s (completo). Captura: 80 paquetes, ambos modos.

### Secuencia capturada (segundos; la primera respuesta tarda ≈ 0,72 s, las demás 12–28 ms)

| Paso | Petición | Respuesta | t (s) |
|---|---|---|---|
| 1 | `POST /auth/register` (JSON con teléfono y consentimiento) | 200, incluye `otp_demo` | 0,00 → 0,72 |
| 2 | `POST /auth/verify` | 200, devuelve `access_token` (JWT) | 0,72 → 0,75 |
| 3 | `GET /location/current/{tel}` sin `Authorization` | **403** | 0,75 |
| 4 | `GET /ws/live/{tel}` con `Upgrade: websocket` (segundo flujo TCP) | **101 Switching Protocols** | 0,81 |
| 5 | `POST /location/update` (4,6097; −74,0817; `app`) | 200, `id=1` | 0,82 |
| 6 | (empuje WebSocket 1, servidor → cliente) | texto JSON | 0,84 |
| 7 | `POST /location/update` (4,615; −74,075; `telegram_bot`) | 200, `id=2` | 0,85 |
| 8 | (empuje WebSocket 2) | texto JSON | 0,86 |
| 9–11 | `GET /location/current`, `/stats`, `/history` | 200 (2 registros; 0,948 km) | 0,87–0,93 |
| 12 | `POST /geofence/set?lat=…&lon=…&radius_meters=500` | 200 | 0,93 |
| 13 | `PATCH /auth/toggle-tracking?enabled=false` | 200 | 0,95 |
| 14 | `POST /location/update` con el rastreo pausado | **403** | 0,96 |
| 15 | Cierre WebSocket (cliente con máscara, servidor sin ella) | — | 0,97 |

(El cliente cuenta 13 pasos porque los dos empujes forman uno solo; hay 12 peticiones HTTP.)

### Componentes en Wireshark

| ID | Componente | Filtro de aislamiento | Paquetes | Campos exactos |
|---|---|---|---|---|
| P2.1 | Todo en loopback | `eth.addr==00:00:00:00:00:00 and ip.src==127.0.0.1 and ip.dst==127.0.0.1` | 80 | Eth `00:00:00:00:00:00` en ambos extremos · IP 127.0.0.1 ↔ 127.0.0.1 · sin ARP. MSS 65495 |
| P2.2 | Flujo REST (*keep-alive*) | `tcp.stream==0` | 63 | Puerto efímero (53688 en la medición) → 8000. Las respuestas y las peticiones con cuerpo JSON viajan en 2 segmentos (cabeceras y cuerpo): Wireshark los reensambla y muestra `[TCP segment of a reassembled PDU]` |
| P2.3 | Flujo WebSocket | `tcp.stream==1` | 17 | Segundo puerto efímero (53696) → 8000 |
| P2.4 | Peticiones HTTP | `http.request` | 12 | 6 `POST`, 5 `GET` y 1 `PATCH` |
| P2.5 | Respuestas HTTP | `http.response` | 12 | 9 × 200, 2 × 403 y 1 × 101 (*Statistics → HTTP → Packet Counter*) |
| P2.6 | Rechazos de acceso | `http.response.code==403` | 2 | `/location/current` sin token (30 B de cuerpo) y `/location/update` con el rastreo pausado (47 B) |
| P2.7 | Upgrade a WebSocket | `http.response.code==101 and http.upgrade=="websocket"` | 1 | Respuesta con `Sec-WebSocket-Accept` |
| P2.8 | Token en claro | `http.authorization contains "Bearer "` | 8 | 8 de las 12 peticiones llevan un JWT (prefijo `eyJhbGciOiJIUzI1Ni…`). Faltan en `register`, `verify`, el 403 sin token y el *upgrade* |
| P2.9 | OTP en claro | `http.file_data contains "otp_demo"` | 1 | Respuesta de `/auth/register` (109 B de JSON). Es el modo demo: sin SMS, el OTP viaja en la respuesta |
| P2.10 | Empuje WebSocket | `websocket.opcode==1 and websocket.mask==0` | 2 | Servidor → cliente, texto sin máscara: `{"latitude":4.6097,"longitude":-74.0817,"recorded_at":"…"}` y `{"latitude":4.615,"longitude":-74.075,…}` |
| P2.11 | Cierre WebSocket | `websocket.opcode==8` | 2 | Uno del cliente (con máscara) y otro del servidor |

### Requisitos de la guía frente a lo capturado

| Requisito de la guía (Parte II) | Qué se ve en Wireshark | Estado |
|---|---|---|
| Registro por número telefónico | `POST /auth/register` y `/auth/verify` | Ejercitado |
| Solicitud y captura de ubicación | `POST /location/update` ×2 (origen `app` y `telegram_bot`) | Ejercitado |
| Actualización periódica (p. ej. cada 10 min) | Dos envíos manuales, sin temporizador | **No aparece** |
| Visualización en mapa | El frontend (:5500) no se arranca: `tcp.port==5500` → 0. Sí hay empuje por WebSocket | **No aparece** |
| Alertas (geofencing) | `POST /geofence/set` | Se define; no se observa ninguna alerta de entrada o salida |
| Historial de ubicaciones | `GET /location/history` → 200 (2 registros) | Ejercitado |
| Acceso seguro | Token Bearer tras la verificación; 403 sin token y con el rastreo pausado | Ejercitado |

### Qué revisar

| Aspecto | Dónde mirarlo | Valor esperado |
|---|---|---|
| Controles de acceso | `http.response.code==403` | 2 |
| Autenticación | `http.authorization` | 8 peticiones con `Bearer` |
| Hallazgo de seguridad: WebSocket sin token | `http.request and http.upgrade and !http.authorization` | 1: el canal `/ws/live/{tel}` se abre sin `Authorization` y recibe 101 |
| Datos en claro | `tls` y *Follow → HTTP Stream* sobre `tcp.stream==0` | `tls` → 0: teléfono, OTP, JWT y coordenadas viajan en claro (aquí solo en loopback) |
| Tiempo real | `websocket` | 4 tramas: 2 mensajes de ubicación y 2 de cierre |
| Consentimiento | Cuerpo de `POST /auth/register` | `consent_accepted: true` junto al teléfono |

### Registro de hallazgo (guía §7)

| Campo | Contenido |
|---|---|
| Identificador | `PARTE2-VIVO` · `evidencias_vivo/parte2/parte2_captura.pcap` · analista: ________ |
| Fecha/hora | 2026-12-06 17:50:47.133 a 17:50:47.607 (UTC−05:00) |
| Origen/destino | 127.0.0.1:<puerto efímero> → 127.0.0.1:8000/TCP (HTTP y WebSocket). Número ficticio `+57 300 123 4567` |
| Observación | 80 paquetes; 12 peticiones HTTP (9 × 200, 2 × 403, 1 × 101); 2 mensajes WebSocket de ubicación; sin TLS; OTP y JWT en claro; WebSocket abierto sin `Authorization` |
| Hipótesis | El sistema de rastreo por consentimiento funciona de extremo a extremo en modo demo. Alternativas benignas: no aplica (prueba funcional autorizada con número ficticio) |
| Validación | Filtros P2.4–P2.11; *Statistics → HTTP → Packet Counter*; *Follow HTTP Stream* |
| Severidad | Informativa (ficha): prototipo. Hallazgos a corregir antes de cualquier uso real: HTTP sin TLS, WebSocket sin token y OTP devuelto en la respuesta |
| Acción | Usar HTTPS/WSS; exigir token en el WebSocket; no devolver el OTP; atender la revisión de seguridad del informe (autorización entre usuarios, rotación de OTP, cifrado en reposo). Solo números de prueba. Responsable: ________ |
| Integridad | `parte2_captura.pcap`, 13 655 B, SHA-256 `dbc37094…ee7f` (completo en el Anexo A) |

### Capturas de pantalla para la entrega

1. *Statistics → HTTP → Packet Counter* (12 peticiones, códigos 200, 403 y 101).
2. *Follow → HTTP Stream* del flujo 0 (con el teléfono y el token anonimizados).
3. Lista con `http.response.code==403`.
4. Lista con `websocket` y el JSON de un empuje.

### Lo que NO prueba

- La captura es de loopback: no dice nada sobre el comportamiento en red real, ni sobre la app
  móvil, el bot de Telegram o el envío de SMS (Twilio está vacío en modo demo).
- Que el flujo funcione no demuestra que el sistema sea seguro: lo observado son precisamente tres
  debilidades (sin TLS, WebSocket sin token, OTP en la respuesta).
- Los datos son de prueba. Si usas un número real, anonimízalo antes de adjuntar capturas.

---

## Anexo A — Evidencias analizadas (integridad)

Las capturas de la mayoría de los casos son del 2026-12-06; `caso6` se regeneró el
2026-12-08 en modo NTP-only. Es el campo «Integridad» de la guía (§7): nombre, tamaño y SHA-256
de la evidencia actual. Cada hash coincide con su archivo `.sha256` y con
`evidencias_vivo/00_INDICE_HASHES_VIVO.txt`. **Si repites un caso, el hash cambia**: vuelve a
calcularlo (`sha256sum evidencias_vivo/*/*_captura.pcap`) y actualiza esta tabla.

| Captura | Tamaño (B) | Paquetes | Inicio (UTC−05:00) | Fin | SHA-256 |
|---|---|---|---|---|---|
| `caso1/caso1_captura.pcap` | 175 138 | 2 452 | 17:47:48.135 | 17:47:53.657 | `a2486eb9618d1240adf7e8bbfc175f09508d5bd6df856a67329259f3e64127ee` |
| `caso2/caso2_captura.pcap` | 15 758 | 114 | 17:48:12.940 | 17:48:20.639 | `be15754b61467bfc4d0e51fcff5e4b8289cd51a1010ad5d9295fe736a9c45161` |
| `caso3/caso3_captura.pcap` | 17 676 | 201 | 17:47:34.326 | 17:47:37.482 | `d833327bc3ef1ae59a62ae02adfb8991d28eec17bcb5a1fa4300a34ef16a9999` |
| `caso4/caso4_captura.pcap` | 186 608 | 1 766 | 17:48:35.321 | 17:48:46.794 | `d371fb70397c5803c011e08ec571ee2269017b3c795a36dd43aa7e91ba03276c` |
| `caso5/caso5_captura.pcap` | 2 248 | 28 | 17:47:58.662 | 17:48:04.014 | `bd33604251f2291383360ec0d372db3145add13dcc4b848aa7ed6b1bac7c8076` |
| `caso6/caso6_captura.pcap` | 12 340 | 118 | 18:59:19.792 | 18:59:28.268 | `94fbb7228a95b80a0e76b966a5a03b39dd7b56fe64603e02710fb9f065cc3ddb` |
| `caso7/caso7_captura.pcap` | 95 182 | 79 | 17:47:22.863 | 17:47:28.982 | `fc8965e3cc2a22046a16323e41f1299388d06e5829a8d5aebfad328e6de8d5a3` |
| `caso8/caso8_captura.pcap` | 46 718 | 667 | 17:47:43.055 | 17:47:43.654 | `842fed884c2b9b398fc9be1bb70a08d9a290dc3223a7b21d718786d480aa1112` |
| `caso9/caso9_captura.pcap` | 104 204 | 654 | 17:48:55.068 | 17:48:58.129 | `70cb59c298a1fe73fb5d7ac0418c221c8f378b82b91b33090b08217829a857d1` |
| `caso10/caso10_captura.pcap` | 17 413 | 77 | 17:49:03.276 | 17:49:04.438 | `9ffd2089a3970c4971d454313551401d54b49bf69e436a06dcf286d995fe5069` |
| `parte2/parte2_captura.pcap` | 13 655 | 80 | 17:50:47.133 | 17:50:47.607 | `dbc37094d3d4a4c798fc4706333b6c3e291c32127eef001c38c822fc608bee7f` |

Las capturas completas y variantes (`inject`, `tunnel`, `hardened`) de los demás casos se midieron
en una copia temporal y no forman parte de `evidencias_vivo/`. La corrida combinada de Caso 6
se documenta en las tablas DNS/NTP, pero la captura actualmente conservada es la NTP-only indicada
arriba.

---

## Anexo B — Qué cambia entre `--quick` y la ejecución completa

`--quick` reduce los conteos de cada generador y limita cada espera a 2 s. Cuando el tráfico no
cambia, las columnas de este documento traen un solo valor.

| Caso | `--quick` | Completo | Efecto en la captura |
|---|---|---|---|
| 1 | 800 SYN por inundación | 3 000 SYN por inundación | 2 452 → 9 052 paquetes. El cliente conecta **después** de la 2.ª inundación (rápido) o **durante** ella (completo) |
| 2 | 6 consultas A y 30 TXT de evento | 15 A y 60 TXT (la ráfaga de 30 no cambia) | 114 → 192 paquetes |
| 3 | Igual | Igual | Sin cambio (≈ 202) |
| 4 | Igual | Igual | Sin cambio (1 766) |
| 5 | `hold` de 9 s | `hold` de 14 s | Sin cambio en la captura (28 paquetes); con `inject` solo se mueve el instante de los FIN (9 s o 14 s) |
| 6 | 40 consultas falsificadas de evento | 80 (la ráfaga de 60 no cambia) | 177 → 259 paquetes |
| 7 | 12 Echo Request de evento | 45 (la ráfaga de 30 no cambia) | 79 → 145 paquetes |
| 8 | Puertos 1–300 y los altos abiertos | 1–1024 y los altos abiertos | 667 → 2 113 paquetes |
| 9 | Igual | Igual | Sin cambio (654) |
| 10 | Igual | Igual | Sin cambio salvo el cierre TCP (72–77) |
| Parte II | Igual | Igual | Sin cambio (80) |

`--time-scale F` multiplica las esperas y la duración máxima de captura; no cambia los conteos.

---

## Anexo C — Contraste con los PCAP didácticos del informe

Cinco casos tienen un PCAP didáctico en `evidencias/` (los casos 3, 4, 6, 9, 10 y la Parte II no).
Los filtros de este documento sirven para ambos tipos de archivo, pero los conteos difieren porque
en el PCAP no hay servidor que responda. Conteos medidos con `tshark` sobre cada archivo:

| Caso | PCAP (`evidencias/`) | Cifras del PCAP | En vivo (rápido) | A tener en cuenta |
|---|---|---|---|---|
| 1 | `caso1_synflood_lab.pcap` | 3 847 SYN, 42 SYN/ACK, 0 ACK (3 889 paquetes) | 1 605 SYN, 829 SYN/ACK, 6 ACK | En vivo el kernel responde y retransmite |
| 2 | `caso2_dnstunnel_lab.pcap` | 847 consultas TXT, 0 respuestas | 66 consultas, 44 respuestas | El PCAP no trae respuestas |
| 5 | `caso5_tcpreset_lab.pcap` | 234 RST, 234 SYN, 0 FIN (936 paquetes) | 6 RST, 6 SYN, 0 FIN | **El RST lleva la IP .1 (gateway) en el PCAP y la IP .20 en vivo**: `ip.src==192.168.50.1 and tcp.flags.reset==1` da 234 y 0. `eth.src==02:aa:00:00:00:01 and tcp.flags.reset==1` da 234 y 6 |
| 7 | `caso7_icmp_lab.pcap` | 3 375 Echo Request, 0 Reply | 49 Request, 26 Reply | El PCAP no trae respuestas |
| 8 | `caso8_portscan_lab.pcap` | 65 535 SYN, 7 SYN/ACK, 65 528 RST (131 070 paquetes) | 354 SYN, 7 SYN/ACK, 304 RST | Mismos 7 puertos abiertos |

---

## Anexo D — Diferencias con la documentación existente y brechas frente a la guía

Todas se midieron o se leyeron en el código. No se modificó ningún archivo existente; son
sugerencias de corrección.

| # | Dónde | Observación | Sugerencia |
|---|---|---|---|
| D1 | `netlab/filters.yaml` (caso 5, botón «Desde el gateway», `ip.src==192.168.50.1`) y `docs/casos/caso5_reset.md` | 0 paquetes en la captura en vivo (el RST sale con la IP .20); 234 en el PCAP didáctico | `eth.src==02:aa:00:00:00:01 and tcp.flags.reset==1` sirve en ambos |
| D2 | `docs/casos/caso10_xmpp.md` (`tls.handshake.type == 1`) | Devuelve 0 sin *Decode As*: Wireshark asocia el 5222 a XMPP | Añadir la regla de §3.4 |
| D3 | `docs/casos/caso7_icmp.md` («`nft` limita Echo Request a 5/s») | El código aplica 3/s con ráfaga 3 (`netlab/scenarios/caso7.py`) | Corregir a 3/s |
| D4 | `netlab/filters.yaml` (caso 7, «Echo Request grande», `icmp.type==8`) | También coincide con los 7 pings de diagnóstico (49 frente a 42) | `icmp.type==8 and data.len>100` |
| D5 | `docs/casos/parte2_rastreo.md` y `INFORME_EJECUCION_PASO_A_PASO.md` («11 pasos») | El cliente ejecuta 13 pasos: 12 peticiones HTTP (una es el *upgrade* de WebSocket) y la recepción de 2 empujes | Actualizar la cifra |
| D6 | Ficha del caso 1 («6 ACK finales, 0,7 % de handshakes completos») | Los 6 ACK puros son del cliente legítimo y del servidor. De los orígenes falsificados hay 0 de 1 600 | Leerlo como 0 % |
| D7 | Ficha del caso 8 («RST/ACK (cerrado): 304») | Cuenta todos los RST: 297 RST/ACK del servidor y 7 RST del escáner | `tcp.flags==0x014` |
| D8 | Ficha del caso 2 («Consultas DNS: 110») | Suma 66 consultas y 44 respuestas | `dns.flags.response==0` |
| D9 | Ficha del caso 6 («factor 9,74×») | Es global. Por intercambio: 1 383 / 77 = 17,96 | Citar ambos |
| D10 | Las 11 fichas, campo «Integridad» | Queda «(pendiente: se completa al cerrar la evidencia)» | Rellenar con el Anexo A |
| D11 | Caso 4 en vivo (`netlab/ml/model.py`) | Entrena con las ventanas benignas y puntúa todas, incluidas las de entrenamiento. La guía pide separar por tiempo o sesión | Documentar la limitación |
| D12 | Caso 6 en vivo | Genera amplificación; la guía lo prohíbe | §1.3 |
| D13 | Caso 9 | La fuente «firewall» es una señal fija del escenario | Declararlo o usar un registro real |
| D14 | Caso 10 | Servidor TLS propio, no Openfire/ejabberd, y TLS directo en lugar de `STARTTLS` | Declararlo |
| D15 | `README.md` («no se generó tráfico de ataque contra ningún sistema») | `evidencias_vivo/` es tráfico real generado en el laboratorio aislado | Aclararlo en el informe |
| D16 | `docs/casos/caso5_reset.md` («3 s en quick; ~29 s en el informe») | El RST llega a 3,0–3,1 s tanto en rápido como en completo (`--idle 3.0`) | Aclararlo |

---

## Anexo E — Reproducir las mediciones con tshark

```bash
# Conteo de un filtro en una captura
tshark -r evidencias_vivo/caso1/caso1_captura.pcap -Y 'ip.src==10.0.0.0/16 && tcp.flags==0x002' | wc -l

# Filtros con !dns.response_in o !icmp.resp_in: dos pasadas
tshark -2 -r evidencias_vivo/caso2/caso2_captura.pcap -Y 'dns.flags.response==0 && dns.id>=0xf000 && !dns.response_in' | wc -l

# Caso 10: Decode As
tshark -d tcp.port==5222,tls -r evidencias_vivo/caso10/caso10_captura.pcap -Y 'tls.handshake.type==11' | wc -l

# Estadísticas equivalentes a los menús de Wireshark
tshark -r <captura> -q -z io,phs                       # Protocol Hierarchy
tshark -r <captura> -q -z conv,tcp                     # Conversations → TCP (también conv,ip, conv,udp, conv,eth)
tshark -r <captura> -q -z endpoints,ip                 # Endpoints → IPv4
tshark -r <captura> -q -z dns,tree                     # Statistics → DNS
tshark -r <captura> -q -z http,tree                    # Statistics → HTTP → Packet Counter
tshark -r <captura> -q -z expert                       # Expert Information
tshark -r <captura> -q -z "io,stat,1,tcp.flags==0x002,tcp.flags==0x012"   # conteo por ventana de 1 s
tshark -r <captura> -q -z conv,tcp,"tcp.window_size_value==2048"          # Conversations con filtro (caso 8)
```

### Filtros clave por caso

| Caso | Filtros |
|---|---|
| 1 | `ip.src==10.0.0.0/16 and tcp.flags==0x002` · `ip.dst==10.0.0.0/16 and tcp.flags==0x012` · `tcp.analysis.retransmission` · `ip.addr==192.168.50.10` |
| 2 | `dns` · `len(dns.qry.name) > 40` · `dns.id >= 0xf000` · `dns.flags.response==0 and !dns.response_in` (`-2`) |
| 3 | `ftp.request.command=="PASS"` · `tcp.srcport in {22, 23, 25} and tcp.len>0` · *Conversations → TCP* (sin respuesta) |
| 4 | `ip.src==10.0.0.0/16 and tcp.flags==0x002` · `ip.src==192.168.50.100 and tcp.flags==0x002` · `icmp.ident==0x1337` |
| 5 | `tcp.flags.reset==1` · `eth.src==02:aa:00:00:00:01 and tcp.flags.reset==1` · `tcp.analysis.duplicate_ack` |
| 6 | `eth.src==02:aa:00:00:00:64 and ip.src==192.168.50.10` · `udp.srcport==53 and !icmp` · `icmp.type==3 and icmp.code==3` · `dns.id >= 0xf000` |
| 7 | `icmp.type==8 and data.len>100` · `icmp.ident==0x1338` · `icmp.type==8 and icmp.ident==0x1338 and !icmp.resp_in` (`-2`) |
| 8 | `tcp.flags==0x002 and tcp.window_size_value==1024` · `tcp.flags==0x014` · `tcp.flags==0x012` · `tcp.window_size_value==2048` |
| 9 | `ip.src==192.168.50.100 and tcp` · `ip.src==192.168.50.100 and icmp` |
| 10 (con *Decode As*) | `tls.handshake.type==11` · `tls.handshake.type==2` · `tls.alert_message` · `tls.app_data` |
| Parte II | `http.request` · `http.response.code==403` · `http.authorization` · `websocket` · `tls` (debe dar 0) |

Si repites los casos, los conteos deterministas de este documento deben volver a salir (los de
las tablas «Componentes»); los que dependen del cierre TCP, del reloj o de los puertos efímeros
cambian. Si algún conteo determinista no coincide, revisa primero que no estés mirando una captura de otra
variante (`--variant`) o de otro modo (`--quick`).

