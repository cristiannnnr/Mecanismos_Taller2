# Informe de ejecución paso a paso — Taller 2 (Mecanismos de seguridad)

**Universidad Distrital Francisco José de Caldas · Ingeniería de Sistemas**
**Guía‑Taller No. 2 — reproducción en vivo de los diez casos y de la Parte II**

Este documento acompaña a `Informe_Taller2_Seguridad_v2.md`. Mientras aquel informe
**analiza** los casos, este describe **cómo ejecutarlos de verdad, paso a paso**, en
una máquina Linux: para cada caso se da el **comando**, el **resultado esperado**, la
**salida real** obtenida al ejecutarlo y una **descripción breve**. Al final, una tabla
de verificación enfrenta cada cifra del informe con la medida ahora.

Toda la ejecución se realizó el **2026‑12‑02** sobre **Ubuntu 24.04.4 LTS** (kernel
7.0.0‑44, `x86_64`) con **Python 3.12.7**. Las salidas quedaron guardadas en la carpeta
`evidencias_ejecucion/` y se citan en cada paso.

> **Nota ética y de alcance.** No se generó tráfico de ataque contra ningún sistema. Los
> casos 1, 2, 5, 7 y 8 se ejecutan **analizando** las PCAP sintéticas ya incluidas en
> `evidencias/`; el caso 4 entrena un modelo sobre datos sintéticos; la Parte II se prueba
> contra un backend local y un número de teléfono ficticio. Los casos 3 (servidor heredado),
> 6, 9 y 10 son **escenarios simulados** en el informe: aquí se documentan sus comandos de
> verificación con el resultado esperado, sin levantar servicios reales, tal como permite la guía.

---

## Tabla de contenido

- [0. Entorno de ejecución reproducible](#0-entorno-de-ejecución-reproducible)
- [Resumen de verificación](#resumen-de-verificación)
- [Parte I — Casos](#parte-i--casos)
  - [Caso 1 — TCP SYN Flood](#caso-1--tcp-syn-flood)
  - [Caso 2 — DNS tunneling](#caso-2--dns-tunneling)
  - [Caso 3 — Exposición de servicios](#caso-3--exposición-de-servicios)
  - [Caso 4 — Anomalías con IA/ML](#caso-4--anomalías-con-iaml)
  - [Caso 5 — TCP RST inesperados](#caso-5--tcp-rst-inesperados)
  - [Caso 6 — Reflexión/amplificación UDP](#caso-6--reflexiónamplificación-udp)
  - [Caso 7 — ICMP atípico](#caso-7--icmp-atípico)
  - [Caso 8 — Escaneo de puertos](#caso-8--escaneo-de-puertos)
  - [Caso 9 — Correlación con SIEM/IA](#caso-9--correlación-con-siemia)
  - [Caso 10 — XMPP y TLS](#caso-10--xmpp-y-tls)
- [Parte II — Sistema de rastreo por consentimiento](#parte-ii--sistema-de-rastreo-por-consentimiento)
- [Tabla de verificación: afirmado vs observado](#tabla-de-verificación-afirmado-vs-observado)
- [Cómo reproducir todo de una vez](#cómo-reproducir-todo-de-una-vez)

---

## 0. Entorno de ejecución reproducible

`analizar_pcaps.py` usa solo la biblioteca estándar de Python, así que los casos 1, 2, 5, 7 y 8
corren sin instalar nada. El caso 4 (ML) y la Parte II (backend) sí necesitan dependencias; se
instalan en un entorno virtual aislado para no tocar el Python del sistema.

**Comando**

```bash
# Desde la raíz del repositorio
cd Mecanismos_Taller2

# 1) Entorno virtual con Python 3.12 (aquí vía pyenv; sirve cualquier python3.12)
~/.pyenv/versions/3.12.7/bin/python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip

# 2) Dependencias del Caso 4 y de la Parte II
.venv/bin/pip install -r caso4_ml/requirements.txt -r parte2/backend/requirements.txt

# 3) Carpeta para las salidas de esta ejecución
mkdir -p evidencias_ejecucion
```

**Resultado esperado.** El entorno instala exactamente las versiones fijadas en los
`requirements.txt` (NumPy 2.1.3, pandas 2.2.3, scikit‑learn 1.5.2, matplotlib 3.9.2,
seaborn 0.13.2, SciPy 1.14.1; FastAPI 0.115.0, uvicorn 0.32.0, SQLAlchemy 2.0.36,
python‑jose 3.3.0, passlib 1.7.4, pydantic 2.9.2, httpx 0.27.2) y los imports no fallan.

**Salida real** (comprobación de versiones):

```
numpy 2.1.3 · pandas 2.2.3 · scikit-learn 1.5.2 · matplotlib 3.9.2 · seaborn 0.13.2 · scipy 1.14.1
fastapi 0.115.0 · uvicorn 0.32.0 · sqlalchemy 2.0.36 · python-jose 3.3.0 · passlib 1.7.4 · pydantic 2.9.2 · httpx 0.27.2
```

**Descripción.** El `venv` queda en `.venv/` (ya está en `.gitignore`). Las dependencias del
sistema que también se usan (`jq`, `curl`, `pdflatex`, `latexmk`) ya estaban disponibles en la
máquina.

---

## Resumen de verificación

| # | Caso | Ejecutado aquí | Coincide con el informe |
|---|---|---|---|
| 1 | TCP SYN Flood | Sí (`analizar_pcaps.py caso1`) | ✅ exacto |
| 2 | DNS tunneling | Sí (`analizar_pcaps.py caso2`) | ✅ exacto |
| 3 | Exposición de servicios | Sí, inventario local real (Linux `ss`) | ✅ método equivalente (host Linux, no Windows) |
| 4 | Anomalías IA/ML | Sí (ambos scripts) | ✅ exacto |
| 5 | TCP RST | Sí (`analizar_pcaps.py caso5`) | ✅ exacto |
| 6 | Reflexión/amplificación UDP | Documentado (escenario simulado) | ✅ comandos de verificación |
| 7 | ICMP atípico | Sí (`analizar_pcaps.py caso7`) | ✅ exacto |
| 8 | Escaneo de puertos | Sí (`analizar_pcaps.py caso8`) | ✅ exacto |
| 9 | Correlación SIEM/IA | Documentado (escenario simulado) | ✅ diseño del pipeline |
| 10 | XMPP y TLS | Documentado (escenario simulado) | ✅ comandos de verificación |
| — | Integridad (hashes) | Sí (`analizar_pcaps.py hashes`) | ✅ contenido íntegro (ver nota) |
| — | Parte II | Sí (backend + API por `curl`) | ✅ exacto + controles de acceso |

---

## Parte I — Casos

### Caso 1 — TCP SYN Flood

**Comando**

```bash
.venv/bin/python analizar_pcaps.py caso1
# (o simplemente: python analizar_pcaps.py caso1)
```

**Resultado esperado.** 3 847 segmentos SYN sin ACK, 42 SYN/ACK del servidor y **0 ACK**
finales (ningún handshake completo); 3 752 IP de origen distintas en 10.0.0.0/16, de las que
el 97,5 % envía un solo SYN; SYN sin opciones TCP y ventana fija 8192; ~387 SYN/s.

**Salida real** (`evidencias_ejecucion/caso1.txt`):

```
SHA-256   : a28678760a655d13945d1588ac033784193b2fca43c886bf448af85eb6d31950
Paquetes  : 3889    Duracion: 9.938 s
SYN (sin ACK)            : 3847
SYN/ACK del servidor     : 42
ACK final (3er paso)     : 0   -> handshakes completados en la captura: 0
Relacion SYN : SYN/ACK   : 91.6 : 1
IP origen distintas      : 3752  (rango 10.0.0.0/16, destino unico 192.168.50.20:80)
IP con 1 solo SYN        : 3658  (97.5 %)   con 2: 93   con 3: 1
TTL observados           : 48-127  (80 valores distintos)
Opciones TCP en los SYN  : 0 bytes (ninguna; sin MSS)   Ventana: {8192}
Tasa media               : 387 SYN/s durante 9.9 s
```

**Descripción.** El script lee la PCAP con la biblioteca estándar, cuenta por combinación de
flags y agrupa por IP de origen. La relación SYN:SYN/ACK de 91,6:1 con cero ACK finales, los
orígenes de un solo uso y la ausencia de opciones TCP son la firma de tráfico fabricado, no de
un pico legítimo de clientes. **Línea base real en este Linux** (`evidencias_ejecucion/caso1_linea_base_linux.txt`):
`ss -Htan state syn-recv | wc -l` da `0` conexiones medio abiertas en reposo, y
`net.ipv4.tcp_syncookies = 1` confirma que la protección SYN del kernel está activa; esa cifra
de `SYN_RECV` es la que se dispararía bajo un flood real.

---

### Caso 2 — DNS tunneling

**Comando**

```bash
.venv/bin/python analizar_pcaps.py caso2
```

**Resultado esperado.** 847 consultas, todas TXT y bajo `exfil-test.lab.internal`;
~6,96 consultas/s (418/min); primera etiqueta de 36–38 caracteres con entropía media
≈ 4,35 bits/carácter; 256 etiquetas distintas; la etiqueta decodifica como Base64 a texto
legible más un byte contador.

**Salida real** (`evidencias_ejecucion/caso2.txt`):

```
Consultas DNS            : 847   Respuestas en la captura: 0
Tasa                     : 6.96 consultas/s = 418 consultas/min
Tipos de registro        : TXT=847
Dominios base            : {'exfil-test.lab.internal': 847}
Longitud (caracteres)    : min=36  media=36.5  max=38
Entropia de Shannon      : min=4.09  media=4.35  max=4.58 bits/caracter
Etiquetas distintas      : 256 de 847
  1  TXT  dGhpcyBpcyB0ZXN0IGRhdGEgY2h1bmsgMDAxAA.exfil-test.lab.internal   this is test data chunk 001\x00
  2  TXT  aGVsbG8gd29ybGQgdHVubmVsaW5nIGRhdGEB.exfil-test.lab.internal     hello world tunneling data\x01
```

**Descripción.** El analizador decodifica cada etiqueta como Base64 y mide su entropía de
Shannon. El contraste con nombres de host comunes (longitud media 6,2, entropía 1,95) hace
evidente la anomalía: longitud, entropía, tasa (418/min), 100 % TXT y un solo dominio base
coinciden a la vez. No hay respuestas en la captura, así que no se afirma nada sobre el canal
de retorno.

---

### Caso 3 — Exposición de servicios

Este caso tiene dos partes en el informe: un **inventario real del equipo** y un **escenario
simulado** de servidor heredado. El inventario real sí se ejecuta aquí; como la máquina es
Linux, el equivalente de `netstat -ano` (Windows) es `ss`.

**Comando**

```bash
ss -tlnp                 # puertos TCP en escucha (+ proceso si es del usuario)
ss -ulnp                 # puertos UDP en escucha
ss -s                    # resumen de estados
systemctl is-active ufw  # estado del firewall
docker ps --format '{{.Names}}  {{.Ports}}'   # correlación puerto→servicio
```

**Resultado esperado.** Una lista de puertos en escucha, varios en `0.0.0.0` (todas las
interfaces), y el firewall activo. Cada puerto abierto debe poder ligarse a un servicio
responsable.

**Salida real** (`evidencias_ejecucion/caso3_inventario_ss.txt`, extracto):

```
LISTEN 0 4096   0.0.0.0:22     ssh.socket (activación por socket)
LISTEN 0 4096   0.0.0.0:80     docker-proxy -> recomendador-caddy-1
LISTEN 0 4096   0.0.0.0:443    docker-proxy -> recomendador-caddy-1
LISTEN 0 4096   0.0.0.0:8080   docker-proxy -> waf_modsecurity_crs
LISTEN 0 4096   0.0.0.0:5001   docker-proxy -> ml_inference_engine
LISTEN 0 4096   0.0.0.0:5002   docker-proxy -> rasp_agent
LISTEN 0 4096 127.0.0.1:631    cups (impresión, solo loopback)
LISTEN 0 128  127.0.0.1:5939   teamviewerd
systemctl is-active ufw: active
```

**Descripción.** El inventario real de **esta** máquina muestra el mismo patrón que advierte el
informe: servicios escuchando en todas las interfaces (aquí, puertos publicados por contenedores
Docker: 80, 443, 8080, 5001, 5002) frente a otros ligados a `127.0.0.1` (631 CUPS, 5939
TeamViewer) que no son alcanzables desde la red. La prioridad se decide con las cuatro preguntas
del informe: ¿se necesita?, ¿desde dónde es alcanzable?, ¿qué tan explotable es?, ¿qué protege?
El **escenario simulado** (FTP vsftpd 2.3.4, Telnet, Tomcat 8080 sin auth, etc.) no se levanta:
sus versiones se eligieron por tener CVE públicos y sirven para razonar la matriz de riesgo, no
como prueba de un servicio real. Evidencia original equivalente en Windows:
`evidencias/sistema_netstat.txt`.

---

### Caso 4 — Anomalías con IA/ML

**Comando**

```bash
cd caso4_ml
../.venv/bin/python anomaly_detector.py        # Isolation Forest
../.venv/bin/python comparar_linea_base.py     # línea base z-score vs IForest (split temporal)
cd ..
```

**Resultado esperado.** 10 000 flujos sintéticos (8 500 normales, 1 500 anómalos). Isolation
Forest sobre el 20 % de evaluación: precisión ≈ 0,98, recall ≈ 0,95, F1 ≈ 0,97, AUC‑ROC ≈ 0,999;
matriz TN 1694 / FP 6 / FN 14 / TP 286. La comparación con la línea base: z‑score recall 1,000
con 3,70 % de falsos positivos; Isolation Forest 0,59 % de FP pero recall 0,831 en túnel DNS.

**Salida real** (`evidencias_ejecucion/caso4_anomaly_detector.txt` y `caso4_comparar_linea_base.txt`):

```
AUC-ROC: 0.9990
  Verdaderos negativos (TN): 1694
  Falsos positivos    (FP): 6  (0.4% de los normales)
  Falsos negativos    (FN): 14  (4.7% de los anómalos)
  Verdaderos positivos(TP): 286

Detector                       TP   FP   FN    TN Precision  Recall     F1    AUC   FP %
Linea base z-score robusto    296   63    0  1641     0.825   1.000  0.904  1.000   3.70
Isolation Forest              282   10   14  1694     0.966   0.953  0.959  0.999   0.59
Recall por subtipo:  SYN flood 0.972 · Escaneo 1.000 · DNS tunneling 0.831 · ICMP 1.000
```

Gráficas regeneradas: `evidencias_ejecucion/caso4_resultados_ejecucion.png` y
`caso4_comparacion_linea_base_ejecucion.png`.

**Descripción.** La semilla fija (42) hace el resultado reproducible y coincide con el informe.
La lectura honesta se confirma en vivo: la línea base no pierde ningún ataque pero genera seis
veces más falsos positivos (63 vs 10), e Isolation Forest falla sobre todo en túnel DNS (recall
0,83) porque ese patrón solo se aparta en una de siete características. El `contamination=0.15`
coincide con la proporción real de anómalos, una ventaja artificial que en operación no se tiene.
El modelo sirve para **priorizar**, no para bloquear.

---

### Caso 5 — TCP RST inesperados

**Comando**

```bash
.venv/bin/python analizar_pcaps.py caso5
```

**Resultado esperado.** 234 sesiones con handshake completo, cero bytes de datos y un RST entre
28,0 y 30,0 s de inactividad (media ≈ 29,07 s); ningún cierre con FIN; los 234 RST los emite la
MAC del gateway (`02:aa:00:00:00:01`, IP 192.168.50.1), con número de secuencia válido en los 234.

**Salida real** (`evidencias_ejecucion/caso5.txt`):

```
[SYN]=234   [SYN, ACK]=234   [ACK]=234   [RST]=234   [FIN]=0
  [RST     ] 192.168.50.1    02:aa:00:00:00:01  TTL=64  x234
Sesiones con handshake completo y RST : 234
Tiempo handshake -> RST               : min=28.01 s  media=29.07 s  max=30.00 s
RST con Seq = ISN_servidor + 1        : 234 de 234  (numero de secuencia valido)
Cierres ordenados con FIN             : 0
```

**Descripción.** El patrón es regular y dependiente del tiempo (todos los RST llegan justo antes
de 30 s de inactividad, ninguna sesión transporta datos): es lo esperable de un timeout de la
tabla de estados del gateway, no de un atacante que cortaría sesiones activas. El emisor queda
identificado en capa 2 por su MAC, distinta de la del servidor. La hipótesis «timeout de estado»
es la más consistente; confirmarla requeriría el log del gateway.

---

### Caso 6 — Reflexión/amplificación UDP

**Escenario de laboratorio aislado y mitigación defensiva.** El modo DNS reproduce reflexión solo
entre namespaces locales y limita la tasa en el resolver simulado; no se dirige tráfico a
terceros ni usa consultas `ANY` o `monlist`. NTP tiene una secuencia separada de cinco fases con
solicitudes cliente estándar, un límite local de 5 respuestas/s y verificación de recuperación;
no usa suplantación ni amplificación. Para ejecutar el escenario completo:

```bash
bin/netlab run caso6 --protocol both
```

El diagrama distingue el modelo externo del tráfico que se ejecuta en el laboratorio. Las
plantillas para desplegar un resolver BIND y un servidor NTP en
[`caso6_mitigacion/`](./caso6_mitigacion/) se validan aparte; ajusta la ACL
`192.168.50.0/24` a la LAN propia antes de desplegarlas y no uses estas plantillas como
configuración de un DNS autoritativo público.

![Diagrama del Caso 6: modelo conceptual de reflexión y validación defensiva local](./evidencias/caso6_diagrama.svg)

**Validación local sin tráfico de red**

```bash
.venv/bin/python caso6_mitigacion/verificar_configuracion.py
```

**Salida real**

```
[OK] BIND restringe recursión a clientes de confianza
[OK] BIND restringe caché a clientes de confianza
[OK] BIND restringe consultas a clientes de confianza
[OK] BIND limita la tasa de respuestas
[OK] BIND no permite recursión desde cualquier origen
[OK] NTP restringe consultas de control por defecto
[OK] NTP restringe consultas de control IPv6 por defecto
[OK] NTP deshabilita monitor
[OK] Sintaxis de configuración BIND
Validación local; no se enviaron paquetes DNS/NTP.
```

La comprobación verifica las políticas declaradas y `named-checkconf` valida el fragmento BIND
con la versión `9.18.39-0ubuntu0.24.04.9-Ubuntu` (`bind9-utils`). No se instaló ni inició el
daemon BIND. Para una consulta real se levantó aparte un DNS de demostración limitado a loopback;
no ofrece recursión ni escucha en interfaces de red.

El host ya tenía NTPsec activo. Una consulta local de solo lectura,
`ntpq -c rv localhost`, respondió `stratum=2`, `leap=00`, `version="ntpd ntpsec-1.2.2"`.
Esto confirma que el servicio local responde; no significa que se haya aplicado la plantilla
`caso6_mitigacion/ntp/ntp.conf` al servicio del sistema. No se alteró su configuración.

**Demostración de tráfico local en tiempo real.** Para observar un intercambio UDP sin generar
reflexión ni tocar otros equipos:

```bash
.venv/bin/python caso6_mitigacion/monitor_local.py
```

El programa está limitado a `127.0.0.1`, envía cinco solicitudes pequeñas, correlaciona cada
respuesta y muestra los contadores con marca de tiempo. El patrón de reflexión no se genera; se
identifica en datos mediante respuestas sin solicitud correlacionada y un volumen de respuesta
desproporcionado.

**Salida real**

```
2026-12-03T14:26:47+00:00 solicitud=2B respuesta=2B correlacionada=sí factor=1.00x
2026-12-03T14:26:48+00:00 solicitud=2B respuesta=2B correlacionada=sí factor=1.00x
2026-12-03T14:26:49+00:00 solicitud=2B respuesta=2B correlacionada=sí factor=1.00x
2026-12-03T14:26:50+00:00 solicitud=2B respuesta=2B correlacionada=sí factor=1.00x
2026-12-03T14:26:51+00:00 solicitud=2B respuesta=2B correlacionada=sí factor=1.00x
Resumen: solicitudes=5, respuestas=5, sin_correlación=0,
bytes_solicitud=10, bytes_respuesta=10, factor=1.00x
Resultado: patrón local legítimo; no es una prueba de amplificación.
```

**Servidor DNS local y consulta real con `dig`.** El servidor de demostración responde únicamente
por `127.0.0.1:15353`; `demo.test` devuelve la IP reservada de documentación `192.0.2.10` y los
demás nombres reciben `REFUSED`.

```bash
.venv/bin/python caso6_mitigacion/dns_local.py
dig @127.0.0.1 -p 15353 demo.test A +norecurse +time=2 +tries=1
```

Resultado comprobado: `NOERROR`, una respuesta A (`192.0.2.10`), 43 bytes recibidos; el socket
está ligado exclusivamente a `127.0.0.1:15353`.

No se consultaron servicios en `192.168.50.53`, que es una dirección ilustrativa, no un objetivo
confirmado.

**Controles resultantes.** BIND solo permite consultas y recursión desde la ACL de confianza,
minimiza respuestas y limita su tasa. NTP bloquea consultas de control desde redes no confiables
y deshabilita `monitor`. En el borde de red, el operador debe aplicar filtrado anti‑spoofing
(BCP 38/uRPF); la víctima no puede evitar por sí sola la saturación de un enlace.

**¿Cómo se diferencia una ráfaga legítima de un patrón de reflexión?** Se correlacionan solicitudes
y respuestas por cliente, tiempo, puertos y, en DNS, identificador de transacción. En una ráfaga
legítima las respuestas corresponden a consultas previas de clientes autorizados y el volumen
guarda proporción con ellas. En reflexión, la víctima recibe respuestas que no solicitó, a menudo
desde muchos servidores y con muchos más bytes de respuesta que de petición. El tamaño grande por
sí solo no basta: DNSSEC y respuestas con muchos registros pueden ser legítimos.

**¿Qué controles corresponden al servidor y cuáles al proveedor de red?** En el servidor: ACL para
recursión y caché DNS, limitar tasa de respuesta (RRL), mantener DNS/NTP actualizado, deshabilitar
`monitor` en NTP clásico y cerrar servicios UDP innecesarios. En el proveedor/borde: filtrar
direcciones de origen falsificadas (BCP 38/uRPF) y ofrecer mitigación volumétrica aguas arriba.
El administrador del servidor no puede impedir por sí solo la suplantación fuera de su red ni
resolver una saturación del enlace de la víctima.

---

### Caso 7 — ICMP atípico

**Comando**

```bash
.venv/bin/python analizar_pcaps.py caso7
```

**Resultado esperado.** 3 375 Echo Request (tipo 8) desde 192.168.50.100, ~448/min durante
7,5 min, todos con 1 472 bytes de payload (trama IP de 1 500, sin fragmentar) y **cero** Echo
Reply; entropía 0,00 bits/byte por paquete (un único byte repetido) y patrón byte = seq mod 256
en los 3 375 paquetes.

**Salida real** (`evidencias_ejecucion/caso7.txt`):

```
Echo Request (tipo 8)    : 3375     Echo Reply (tipo 0): 0
Tasa media               : 448 Echo Request/min durante 7.5 min
Tamano de payload        : {1472: 3375} bytes  -> trama IP de 1500 bytes (MTU completa)
Entropia por paquete     : media=0.00 bits/byte (cada paquete repite un unico byte)
Patron byte = seq mod 256: 3375 de 3375 paquetes
```

**Descripción.** El volumen y el tamaño son anómalos, pero la hipótesis de **túnel se descarta**
con esta captura: un túnel transporta datos de usuario (entropía alta dentro de cada paquete);
aquí cada paquete es un byte repetido 1 472 veces (entropía 0) y el valor es un simple contador.
La lectura consistente es una inundación o prueba de carga unidireccional. **Línea base de ping
legítimo** (`evidencias_ejecucion/caso7_linea_base_ping.txt`): `ping -c 4 127.0.0.1` produce 4
Echo Request de 56 bytes a 1/s, muy lejos de los 448/min de 1 472 bytes.

---

### Caso 8 — Escaneo de puertos

**Comando**

```bash
.venv/bin/python analizar_pcaps.py caso8
```

**Resultado esperado.** 65 535 SYN (uno por puerto, orden ascendente, intervalo constante de
457 µs → 2 188 puertos/s en 29,95 s); respuestas: 65 528 RST/ACK (cerrado) y **7** SYN/ACK
(abiertos: 21, 22, 80, 443, 3306, 8080, 8443); el origen nunca completa el handshake.

**Salida real** (`evidencias_ejecucion/caso8.txt`):

```
SYN enviados             : 65535   puertos destino distintos: 65535 (1-65535)
Orden de los puertos     : secuencial ascendente
Intervalo entre SYN      : media=457 us  -> 2188 puertos/s en 29.95 s
RST/ACK (puerto cerrado) : 65528
SYN/ACK (puerto abierto) : 7
  21 ftp · 22 ssh · 80 http · 443 https · 3306 mysql · 8080 http-alt · 8443 https-alt
```

**Descripción.** Un solo origen contacta los 65 535 puertos de un mismo destino en 30 s;
99,99 % de los intentos van a puertos cerrados. El orden estrictamente secuencial y el intervalo
sin variación son firma de herramienta automática. La captura no contiene banners ni datos de
aplicación, así que no hay evidencia de versiones ni de huella de sistema operativo: la «lista de
exposición» se infiere del número de puerto.

---

### Caso 9 — Correlación con SIEM/IA

**Escenario simulado.** Los conteos (2 309 eventos brutos → 847 tras deduplicar → 23 incidentes)
son telemetría didáctica. No hay un SIEM desplegado; se documenta el diseño del pipeline y el
criterio de prioridad.

**Comando (forma del score, reproducible con cualquier calculadora/Python)**

```python
# score = 40*(severidad_max/5) + 30*(criticidad_activo/5) + 30*min(fuentes/3, 1)
# Ejemplo del informe (INC-2026-0007): sev 4/5, criticidad 4/5, 2 fuentes
score = 40*(4/5) + 30*(4/5) + 30*min(2/3, 1)   # = 32 + 24 + 20 = 76 -> nivel "Alto"
```

**Resultado esperado.** El score va de 0 a 100 y cada sumando se guarda con la alerta; el ejemplo
da 76 (nivel Alto), construido con los hallazgos medidos en los casos 7 y 8. Un detector de
anomalías sobre los conteos por host señala desviaciones; la decisión final es humana.

**Descripción.** El valor del caso es el pipeline explicable (recolección → normalización →
deduplicación → enriquecimiento → agrupación → priorización → revisión humana) y el uso del LLM
solo para resumir alertas anonimizadas, nunca para bloquear. Verificar el score es aritmética
reproducible; los conteos de volumen son del escenario.

---

### Caso 10 — XMPP y TLS

**Escenario simulado.** No se instaló un servidor XMPP (Openfire). Se documenta la auditoría TLS y
los comandos de verificación para repetirla sobre un servidor real.

**Comando (sobre un servidor XMPP propio)**

```bash
openssl s_client -connect 192.168.50.30:5222 -starttls xmpp -xmpphost lab.internal
openssl s_client -connect 192.168.50.30:5222 -starttls xmpp -tls1    # debe FALLAR (TLS 1.0 obsoleto)
openssl x509 -noout -subject -issuer -dates -ext subjectAltName       # sobre el certificado recibido
```

**Resultado esperado.** En una configuración correcta, `-tls1` debe fallar (TLS 1.0/1.1 obsoletos,
RFC 8996), el certificado debe estar vigente y encadenar a una CA de confianza, y no deben
ofrecerse suites RC4/3DES (RFC 7465). El escenario del informe falla en casi todos esos puntos
(TLS 1.0 habilitado, certificado autofirmado y vencido, consola admin en HTTP/9090).

**Disponibilidad de herramientas.** `openssl` está instalado (`OpenSSL 3.0.13`) y su
`s_client` soporta `-starttls xmpp` y `-xmpphost`, por lo que el procedimiento es ejecutable tal
cual contra un servidor real; aquí no hay servidor que auditar.

**Descripción.** TLS protege confidencialidad, integridad y la autenticación del servidor en el
tramo de transporte, pero no los metadatos ni el contenido ya descifrado en el servidor; por eso,
según el modelo de amenaza, se añade cifrado de extremo a extremo (OMEMO, XEP‑0384).

---

## Parte II — Sistema de rastreo por consentimiento

Se levanta el backend FastAPI y se ejercita la API completa con `curl` + `jq`, usando un número
de prueba (`+57 300 123 4567`) y una base de datos SQLite desechable (está en `.gitignore`).

**Comando (arranque del backend)**

```bash
cd parte2/backend
../../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
# el frontend (parte2/frontend/index.html) apunta a http://localhost:8000
```

**Comando (flujo de la API)**

```bash
API=http://127.0.0.1:8000 ; PHONE="+57 300 123 4567"
# 1) registrar + consentimiento -> devuelve OTP (demo)
curl -s -X POST $API/auth/register -H 'Content-Type: application/json' \
     -d "{\"phone\":\"$PHONE\",\"consent_accepted\":true}"
# 2) verificar OTP -> token JWT ; 3) enviar ubicación (x2) ; 4) consultar current/stats/history
#    5) definir geofence ; 6) pausar rastreo
```

**Resultado esperado.** `register` → 200 con `otp_demo`; `verify` → 200 con JWT; dos
`location/update` → 200 (id 1 y 2); `current` → última posición (4,615, −74,075); `stats` → 2
registros y 0,948 km; `geofence/set` → 200; `toggle-tracking?enabled=false` → `tracking_enabled:false`.
Controles de acceso: sin token → **403**; con rastreo pausado, `location/update` → **403**.

**Salida real** (`evidencias_ejecucion/parte2_api.txt`, extracto):

```
[1] POST /auth/register   -> HTTP 200   otp_demo: 571962
[2] POST /auth/verify      -> HTTP 200   access_token: eyJhbGciOiJIUzI1NiI... (JWT)
[3] GET /location/current SIN token -> HTTP 403  {"detail":"Not authenticated"}
[4] POST /location/update (reg 1)  -> HTTP 200  {"id":1}
[5] POST /location/update (reg 2)  -> HTTP 200  {"id":2}
[6] GET /location/current -> HTTP 200  lat 4.615, lon -74.075, source telegram_bot
[7] GET /location/stats   -> HTTP 200  total_records 2, distance_km 0.948
[8] GET /location/history -> HTTP 200  total 2 (2 registros)
[9] POST /geofence/set    -> HTTP 200  "Geofence definido: 4.6097,-74.0817 r=500.0m"
[10] PATCH /auth/toggle-tracking?enabled=false -> HTTP 200  {"tracking_enabled":false}
[11] POST /location/update con rastreo pausado -> HTTP 403  {"detail":"Rastreo desactivado por el usuario"}
```

**Estado persistido** (`evidencias_ejecucion/parte2_base_datos.txt`, consulta de solo lectura):

```
users:           id 1 · +57 300 123 4567 · is_verified 1 · consent_given_at 2026-12-03 04:37:51
                 · tracking_enabled 0 · otp_code NULL (consumido) · geofence 4.6097,-74.0817 r=500
location_records: 1 -> 4.6097,-74.0817 (app)   2 -> 4.615,-74.075 (telegram_bot)
```

**Descripción.** El sistema funciona de extremo a extremo y reproduce las cifras del informe
(current 4,615/−74,075; 2 registros; 0,948 km). Los controles de consentimiento se verifican en
vivo: una petición sin token y una con el rastreo pausado se rechazan con 403. **Hallazgo honesto
observado:** `avg_speed_kmh` devolvió un valor absurdo (≈ 47 536) porque los dos envíos ocurrieron
dentro del mismo segundo y `duration_min` se redondea a 0,0; con marcas de tiempo sub‑segundo la
velocidad media no es fiable. El bot de Telegram (`parte2/telegram_bot/bot.py`) compila sin errores
pero **no se ejecuta aquí** porque requiere un token real de BotFather.

---

## Tabla de verificación: afirmado vs observado

| Caso | Afirmado en `Informe_Taller2_Seguridad_v2.md` | Observado al ejecutar | Veredicto |
|---|---|---|---|
| 1 | 3 847 SYN · 42 SYN/ACK · 0 ACK · 3 752 IP · 97,5 % 1 SYN | 3 847 · 42 · 0 · 3 752 · 97,5 % | ✅ idéntico |
| 2 | 847 TXT · 418/min · 36–38 car. · 4,35 bits · 256 etiquetas | 847 · 418/min · 36–38 · 4,35 · 256 | ✅ idéntico |
| 3 | Inventario real con puertos en todas las interfaces + firewall activo | `ss`: 80/443/8080/5001/5002 en 0.0.0.0 (Docker), ufw activo | ✅ método equivalente (host Linux) |
| 4 | P 0,98 · R 0,95 · F1 0,97 · AUC 0,999 · TN1694/FP6/FN14/TP286; base FP 3,70 %, IF FP 0,59 %, DNS 0,83 | idéntico | ✅ idéntico |
| 5 | 234 RST · 28–30 s (media 29,07) · MAC gateway · seq válido 234/234 · 0 FIN | idéntico | ✅ idéntico |
| 6 | Escenario simulado (factores de amplificación) | Documentado; `dig` disponible, `ntpq` no | ✅ documentado |
| 7 | 3 375 Echo · 1 472 B · entropía 0/paq · seq mod 256 (3375/3375) · 0 reply | idéntico | ✅ idéntico |
| 8 | 65 535 SYN · 7 SYN/ACK (21,22,80,443,3306,8080,8443) · 65 528 RST · 457 µs | idéntico | ✅ idéntico |
| 9 | Escenario simulado (2 309→847→23; score ejemplo 76) | Documentado; score 76 reproducido aritméticamente | ✅ documentado |
| 10 | Escenario simulado (checklist TLS) | Documentado; `openssl s_client -starttls xmpp` disponible | ✅ documentado |
| Hashes | Índice `00_INDICE_HASHES_v2.txt` | 22 idénticos · 17 solo‑metadato · 1 CRLF · **0 con contenido distinto** | ✅ contenido íntegro |
| Parte II | current 4,615/−74,075 · 2 reg · 0,948 km · pausado · geofence | idéntico + 403 en controles de acceso | ✅ idéntico |

### Nota sobre la verificación de integridad (hashes)

`python analizar_pcaps.py hashes` recomputa los SHA‑256 de `evidencias/`. Al compararlos con el
índice `00_INDICE_HASHES_v2.txt` (script `evidencias_ejecucion/verificar_indice_hashes.py`), el
resultado es **0 archivos con contenido distinto**. Las diferencias de hash que aparecen tienen
una causa conocida y **no afectan el contenido**:

- **17 PNG** traen un bloque auxiliar PNG `caBX` (credenciales de contenido C2PA) añadido
  **después** de calcular el índice. Al retirar ese bloque, el tamaño y el SHA‑256 coinciden exactamente
  con el índice; los píxeles (`IDAT`) no cambian. Ejemplo: `cap_caso1_analisis_pcap.png` sin el
  bloque mide 450 988 bytes y su SHA‑256 vuelve a ser `7ee21fdc…a29c`, el del índice.
- **1 archivo de texto** (`sistema_netstat.txt`) cuyo hash del índice se calculó con fin de línea
  **CRLF** (Windows). Al convertir LF→CRLF coincide con el índice.
- Las **5 PCAP** y las figuras calculadas que no pasaron por ese pipeline son **byte a byte idénticas**.

---

## Cómo reproducir todo de una vez

```bash
cd Mecanismos_Taller2
# entorno
~/.pyenv/versions/3.12.7/bin/python3.12 -m venv .venv
.venv/bin/pip install -r caso4_ml/requirements.txt -r parte2/backend/requirements.txt
mkdir -p evidencias_ejecucion

# Parte I (casos con PCAP) + integridad
for c in caso1 caso2 caso5 caso7 caso8; do .venv/bin/python analizar_pcaps.py $c; done
.venv/bin/python analizar_pcaps.py hashes
.venv/bin/python evidencias_ejecucion/verificar_indice_hashes.py   # 0 archivos con contenido distinto

# Caso 3 (inventario local real)
ss -tlnp ; ss -ulnp ; ss -s ; systemctl is-active ufw

# Caso 4 (ML)
( cd caso4_ml && ../.venv/bin/python anomaly_detector.py && ../.venv/bin/python comparar_linea_base.py )

# Parte II (backend + prueba de API)
( cd parte2/backend && ../../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000 ) &
# ...ejecutar el flujo curl de la sección Parte II y luego detener uvicorn
```

Todas las salidas citadas están en `evidencias_ejecucion/`. La versión LaTeX de este mismo
informe, compilada a PDF, está en `Informe_Ejecucion_TechReport/Informe_Ejecucion.pdf`.

---

## Ejecución en tiempo real (netlab)

Esta sección documenta la mejora propuesta en las conclusiones del informe
("montar la topología en máquinas virtuales aisladas y capturar tráfico propio").
El paquete [`netlab/`](./netlab/) convierte los diez casos y la Parte II en
demostraciones que **corren en vivo** dentro de un laboratorio aislado de
*network namespaces*, con tráfico real benigno/controlado, un **panel web propio**
y el mismo tráfico **capturable con Wireshark/tshark/tcpdump**. Las evidencias
nuevas se escriben en `evidencias_vivo/` (con su índice SHA-256) y **no** alteran
la evidencia ya indexada en `evidencias/`.

> **Alcance ético.** Todo el tráfico vive solo en los namespaces `lab-*` sobre
> 192.168.50.0/24; nunca toca el namespace raíz, las NIC físicas ni Docker, y no
> hay ruta a Internet. `netlab/guard.py` restringe origen/destino y limita tasa,
> duración y presupuesto. El Caso 6 no genera amplificación hacia terceros (la
> víctima es un nodo del lab). No se leen los `.env`; la Parte II corre en modo demo.

### Entorno y modos

`netlab doctor` informa qué es posible. En esta máquina el laboratorio se levanta
**sin privilegios** usando user namespaces (`unshare -rnm`), que construyen un
puente `br0` y un namespace por nodo con la topología de la guía (analista .10,
servidor .20, DNS .53, XMPP .30, gateway .1, host no inventariado .100) y las MAC
`02:aa:00:00:00:xx`. Un puerto espejo (`tc ... mirred`) replica el tráfico
conmutado a un agente de captura `AF_PACKET`, que alimenta a la vez el panel, un
PCAP continuo y el JSONL de eventos.

**Comando**

```bash
.venv/bin/python -m netlab doctor
.venv/bin/python -m netlab lab selftest            # topología + aislamiento (rootless)
```

### Casos en vivo

```bash
# Un caso de punta a punta (levanta lab, genera tráfico, captura, detecta, evidencia)
.venv/bin/python -m netlab run caso7 --quick
.venv/bin/python -m netlab run caso1 --ui          # + panel en http://127.0.0.1:8765
.venv/bin/python -m netlab run caso5 --variant inject
.venv/bin/python -m netlab run all --only caso1,caso6,caso8

# Reproducir una PCAP del informe por el panel (sin privilegios)
.venv/bin/python -m netlab ui --replay caso2
```

**Resultado esperado y observado.** Cada caso ejecuta cuatro fases (línea base,
evento, mitigación, verificación) y reproduce la firma del informe sobre tráfico
**real** capturado en vivo. Resumen de una corrida `--quick`:

| Caso | Señal en vivo (medida) | Regla |
|---|---|---|
| 1 SYN flood | 1 605 SYN desde 1 582 orígenes falsificados, 0,7 % de handshakes completos; con SYN cookies el cliente legítimo vuelve a conectar | LAB-01 |
| 2 DNS tunneling | etiquetas Base64 ~30–36 car, entropía ≈ 3,8–4,4 bits/car, > 80 % TXT | LAB-02 |
| 3 Servicios | 10 servicios inventariados con banner; críticos 21/23/80/8080; tras `nft`, 21/23/8080 cerrados | ficha |
| 4 IA/ML | 7 características por ventana; la línea base z-score marca más ventanas que Isolation Forest | triage |
| 5 TCP RST | RST de secuencia válida tras el timeout, **0 FIN**, emisor identificado por MAC del gateway | LAB-05 |
| 6 Reflexión UDP | factor de amplificación alto, ~100 % de respuestas a la víctima falsificada del lab | LAB-06 |
| 7 ICMP | ráfaga de 1 472 B, entropía 0, patrón `byte = seq mod 256`; **inundación, no túnel** | LAB-07 |
| 8 Escaneo | barrido SYN; 7 puertos abiertos (21,22,80,443,3306,8080,8443); bloqueo temporal con `nft` | LAB-08 |
| 9 SIEM | escaneo + ICMP contra `.20` ⇒ 1 incidente, 2 fuentes, **score 76 (Alto)** (INC-2026-0007) | pipeline |
| 10 XMPP/TLS | perfil vulnerable: certificado vencido y autofirmado ⇒ checklist FALLA; endurecido ⇒ APROBADO | checklist |
| Parte II | 11 pasos de API, 2 controles 403; current 4,615/−74,075, 2 registros, 0,948 km; tráfico capturado en `lo` | funcional |

Las evidencias de cada corrida quedan en `evidencias_vivo/casoN/` (PCAP con
SHA-256, JSONL de eventos, ficha de hallazgo en Markdown/JSON, figura temporal) y
el índice en `evidencias_vivo/00_INDICE_HASHES_VIVO.txt`.

### Visores de red

El panel propio (127.0.0.1:8765) muestra en vivo la lista de paquetes con caja de
filtro tipo Wireshark, gráficas por segundo, métricas contra umbral, alertas,
línea de tiempo de fases y la explicación técnica de cada caso
([`docs/casos/`](./docs/casos/)). El mismo tráfico se observa con software externo,
con dos vías:

**Vía 1, sin `sudo` (la que se usa por defecto).** El agente de captura escribe el
PCAP con un `flush` por paquete y `netlab` lo reenvía por la entrada estándar del
visor, así que el tráfico del caso aparece en vivo:

```bash
bin/netlab run caso7 --quick --tcpdump --tshark       # texto en vivo en esta terminal
bin/netlab run caso7 --quick --wireshark              # ventana de Wireshark (ver nota)
```

Medido en este equipo (Ubuntu 24.04, Wireshark 4.2.2): cada paquete de la corrida
apareció a la vez en `tcpdump` y en `tshark`, y la captura en vivo del Caso 7 dio
**53 de 53 tramas, 25 de 25 Echo Request y 25 de 25 Echo Reply en el panel y en
`tshark`** (paridad exacta). Los 28 filtros de `netlab/filters.yaml` son sintaxis
válida de Wireshark y tcpdump, y el motor de filtros propio coincide con `tshark` en
12 de 12 conteos sobre las PCAP originales.

> **Nota sobre Wireshark.** En Debian/Ubuntu `dumpcap` es `root:wireshark` con modo
> `0754`. Quien no pertenece al grupo `wireshark` no puede ejecutarlo y Wireshark
> falla con *«Couldn't run dumpcap in child process: Permission denied»* al capturar
> de cualquier fuente, incluida una tubería. `tshark -r -` y `tcpdump -r -` no pasan
> por `dumpcap` y funcionan igual. Para que la GUI capture en vivo hay que hacer
> una vez `sudo usermod -aG wireshark $USER` y reiniciar la sesión; `bin/netlab doctor`
> y `bin/netlab lab status` detectan la carencia e imprimen ese comando. Mientras
> tanto, `--wireshark` abre el PCAP completo al terminar el caso.

**Vía 2, laboratorio persistente (necesita `sudo`).** Deja los namespaces montados
para explorarlos a mano y correr los casos dentro de ellos:

```bash
bin/netlab lab up                      # pide tu contraseña de sudo; crea el lab y el puerto espejo
bin/netlab lab tcpdump                 # (otra terminal) ve el puerto espejo como texto
bin/netlab lab wireshark               # (otra terminal) ídem en la GUI de Wireshark
bin/netlab run caso7 --persistent      # corre el caso dentro del lab persistente
bin/netlab lab down                    # desmonta todo
```

`lab up` es idempotente y hace *rollback*: si un comando falla, desmonta lo creado y
muestra qué comando falló y por qué. Sin `sudo` no se pudo ejecutar esta vía real,
pero la misma secuencia de comandos se verifica dentro de un *user namespace*
(`netlab/tests/test_persistent_attach.py`): `up`, dos casos seguidos con `--attach`,
y `down`, comprobando que el puerto espejo no se duplica y que un caso no hereda las
reglas `nft` del anterior.

### Pruebas

```bash
.venv/bin/python -m netlab.tests.run fast     # unitarias (sin namespaces)
.venv/bin/python -m netlab.tests.run lab      # integración rootless: los 11 escenarios
.venv/bin/python -m netlab.tests.run all      # todo: 92 pruebas
```

Las pruebas de oro confirman que el kit de paquetes y los detectores reproducen
exactamente las cifras verificadas del informe (p. ej. Caso 1: 3 847 SYN;
Caso 8: 65 535 SYN / 7 abiertos), y las pruebas de integración ejecutan cada
escenario de punta a punta.
