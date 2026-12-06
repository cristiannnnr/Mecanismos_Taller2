# Caso 10 — Mensajería XMPP: interceptación y errores de TLS

## Objetivo y componentes

Auditar en vivo la configuración TLS de un servidor de mensajería real del lab,
contrastando un perfil vulnerable con uno endurecido.

```mermaid
flowchart LR
  ana["lab-analyst (auditoría TLS)"] --> sw(("lab-sw: span"))
  sw --> xmpp["lab-xmpp :5222 (TLS, perfil vulnerable|hardened)"]
  sw --> cap["captura (handshake TLS)"]
```

## Elaboración paso a paso

1. **Handshake**: conexiones TLS al servidor (quedan en la captura, `tcp.port ==
   5222`).
2. **Auditoría**: `netlab.tools.tls_audit` extrae versión, suite, vigencia,
   cadena y nombre, y produce un checklist.
   - `--variant vulnerable` (por defecto): certificado autofirmado y vencido ⇒
     el checklist FALLA.
   - `--variant hardened`: certificado de CA de laboratorio vigente, TLS ≥ 1.2 ⇒
     APROBADO.

## Anatomía del protocolo

TLS autentica al servidor (certificado), y cifra e integra el transporte. Un
certificado vencido o autofirmado rompe la autenticación; versiones y suites
obsoletas (TLS 1.0, RC4, 3DES) rompen la confidencialidad. TLS **no** protege los
metadatos ni el contenido ya descifrado en el servidor.

## Parámetros y umbrales justificados

Checklist: TLS ≥ 1.2, no aceptar TLS 1.0/1.1, certificado vigente, cadena de
confianza (no autofirmado) y nombre coincidente. Los perfiles se eligen para que
el contraste sea inequívoco.

## Comandos y filtros de Wireshark

```
tcp.port == 5222
tls.handshake.type == 1        (Client Hello)
```
```
openssl s_client -connect 192.168.50.30:5222 -starttls xmpp -xmpphost lab.internal
openssl s_client -connect 192.168.50.30:5222 -tls1        # debe FALLAR
```

## Resultados esperados

- vulnerable: `expired = true`, `self_signed = true`, veredicto **FALLA**.
- hardened: `expired = false`, `self_signed = false`, veredicto **APROBADO**.

El servidor de laboratorio usa TLS directo en 5222; para un servidor XMPP real se
usa `openssl s_client -starttls xmpp` (documentado arriba).

## Falsos positivos y límites

Un certificado interno en pruebas o la compatibilidad con clientes antiguos
pueden explicar una configuración débil, pero no la hacen segura. El escenario es
de laboratorio (no se instaló Openfire/ejabberd).

## Controles

Exigir TLS 1.2/1.3 con suites AEAD, certificado de CA vigente con el nombre
correcto, cerrar la consola HTTP, SCRAM para autenticación; E2EE (OMEMO) según el
modelo de amenaza.

## Preguntas de análisis

- **¿Qué protege TLS y qué no?** Protege confidencialidad, integridad y
  autenticación del servidor en el tramo; no los metadatos, ni el contenido en el
  servidor, ni sirve si el cliente acepta certificados inválidos.
- **¿Transporte vs extremo a extremo?** El transporte protege cada tramo (el
  servidor ve el contenido); el E2EE mantiene las claves solo en los extremos.
  Son complementarios.

## Alcance ético

Servidor y auditoría dentro del lab, con certificados generados al vuelo. No se
intercepta tráfico de terceros.
