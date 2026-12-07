# Parte II — Sistema de rastreo de ubicación por consentimiento

Sistema académico para rastreo de ubicación basado en consentimiento explícito.
El usuario rastreado aprueba el seguimiento mediante un OTP de un solo uso y puede
pausarlo o borrar sus datos en cualquier momento.

## Arquitectura

```
Telegram Bot ──► Backend FastAPI ──► SQLite
                      │
              Frontend (Leaflet.js)
```

| Componente | Archivo | Tecnología |
|---|---|---|
| Backend | `backend/main.py` | FastAPI, JWT, WebSocket |
| Base de datos | `backend/database.py` | SQLAlchemy + SQLite |
| Bot Telegram | `telegram_bot/bot.py` | python-telegram-bot |
| Panel web | `frontend/index.html` | Leaflet.js + OpenStreetMap |

## Endpoints principales

| Método | Ruta | Función |
|---|---|---|
| POST | `/auth/register` | Registro con OTP de consentimiento |
| POST | `/auth/verify` | Verifica OTP → JWT (8 h) |
| DELETE | `/auth/revoke` | Elimina todos los datos del usuario |
| PATCH | `/auth/toggle-tracking` | Activa / pausa el rastreo |
| POST | `/location/update` | Guarda ubicación + source |
| GET | `/location/current/{p}` | Última ubicación |
| GET | `/location/history/{p}` | Historial paginado |
| POST | `/geofence/set` | Define zona circular |
| WS | `/ws/live/{phone}` | Tiempo real WebSocket |

## Instalación

```bash
# Backend
cd backend
pip install -r requirements.txt
python main.py

# Bot Telegram
cd telegram_bot
cp .env.example .env
# Edita .env con tu token de @BotFather
pip install -r requirements.txt
python bot.py
```

## Configuración del bot

Edita `telegram_bot/.env`:

```
TELEGRAM_BOT_TOKEN=tu_token_aqui
API_BASE=http://localhost:8000
```

## Flujo de uso

1. Usuario envía `/start` al bot de Telegram
2. Bot solicita número de teléfono (botón de contacto)
3. Backend genera OTP y lo envía al número registrado
4. Usuario confirma con `/accept <OTP>`
5. Bot queda autorizado para enviar ubicación
6. Panel web en `frontend/index.html` muestra ubicación en tiempo real

## Seguridad

- OTP de un solo uso con expiración de 10 minutos
- JWT con expiración de 8 horas
- El rastreo requiere consentimiento explícito — no se activa sin aprobación
- El usuario puede pausar o borrar sus datos en cualquier momento (`/revoke`)
