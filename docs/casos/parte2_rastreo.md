# Parte II — Sistema de rastreo de ubicación por consentimiento

## Objetivo y componentes

Correr el backend FastAPI existente (sin tocar su lógica) y observar en vivo su
tráfico de API mientras se ejercita el flujo completo, verificando los controles
de acceso.

```mermaid
flowchart LR
  cli["cliente httpx"] -->|REST + WebSocket| lo(("loopback 'lo'"))
  lo --> api["backend FastAPI 127.0.0.1:8000"]
  lo --> cap["captura en 'lo' → panel"]
```

## Elaboración paso a paso

1. **Arranque**: se levanta `parte2/backend` (uvicorn) desde un directorio
   desechable, en modo demo (Twilio vacío, SQLite nueva). No se lee el `.env`.
2. **Flujo de API** (`netlab.tools.parte2_client` con httpx):
   registrar número → verificar OTP → enviar ubicación (×2) → consultar
   current/stats/history → definir geofence → pausar rastreo.
3. **Controles de acceso**: petición sin token → 403; con rastreo pausado,
   `location/update` → 403.

## Anatomía (de la aplicación)

API REST con autenticación por número + OTP (JWT), SQLite para persistencia y un
WebSocket `/ws/live/{phone}` para actualizaciones en tiempo real. El consentimiento
es obligatorio; el titular controla el rastreo (pausar/revocar).

## Parámetros y umbrales justificados

- Número de prueba `+57 300 123 4567`; coordenadas de Bogotá.
- Modo demo: el OTP se devuelve en la respuesta (sin SMS) porque las variables de
  Twilio se fuerzan vacías sin tocar el `.env`.

## Comandos y filtros de Wireshark

```
tcp.port == 8000          tráfico de la API
tcp.port == 5500          frontend
```
```
ip netns exec <ns> tcpdump -Z root -ni lo tcp port 8000
```

## Resultados esperados

11 pasos de API con sus códigos; 2 respuestas 403 (sin token y con rastreo
pausado). Reproduce las cifras del informe: última ubicación 4,615 / −74,075,
2 registros, 0,948 km. El tráfico de la API queda capturado en `lo`.

## Falsos positivos y límites

Es un prototipo: la revisión de seguridad del informe lista los puntos pendientes
(por ejemplo, autorización entre usuarios, rotación de OTP, cifrado en reposo)
antes de cualquier uso real. La velocidad media no es fiable con marcas de tiempo
sub-segundo.

## Controles

Consentimiento explícito obligatorio, control por token, posibilidad de pausar y
revocar (borrado de datos). Usar únicamente con números de prueba.

## Preguntas de análisis

- **¿Qué garantiza el consentimiento?** Que solo se registra la ubicación que el
  titular envía voluntariamente tras aceptar; sin token no se accede, y el
  titular puede pausar o revocar.

## Alcance ético

Prueba funcional autorizada con número ficticio y base de datos desechable. No se
rastrea a ninguna persona real ni se envían SMS.
