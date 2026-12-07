# Ficha de hallazgo — caso10

  Identificador         : CASO-10-VIVO
  Fecha/hora            : 2026-12-06T17:49:05-05:00
  Origen/destino        : lab-analyst 192.168.50.10 → lab-xmpp 192.168.50.30:5222
  Observación           : Perfil vulnerable: TLS TLSv1.3, vencido, autofirmado; veredicto FALLA.
  Hipótesis             : Configuración TLS nunca endurecida (perfil vulnerable) o correcta (hardened).
  Alternativas benignas : Entorno de pruebas con certificado interno; compatibilidad con clientes antiguos.
  Validación            : ssl.getpeercert + openssl s_client; verificación de vigencia, cadena, versión y suite.
  Severidad             : Alta (vulnerable): confidencialidad de mensajes y credenciales.
  Acción                : Exigir TLS 1.2+/1.3, certificado de CA vigente, cerrar consola HTTP, SCRAM; E2EE (OMEMO) según amenaza.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Perfil**: vulnerable
- **Alcanzable**: True
- **Versión TLS negociada**: TLSv1.3
- **Suite**: TLS_AES_256_GCM_SHA384
- **Subject**: CN=lab.internal
- **Issuer**: CN=lab.internal
- **Vence**: 2025-12-06T22:49:01+00:00
- **Vencido**: True
- **Autofirmado**: True
- **Acepta TLS 1.0/1.1**: True
- **Checklist**: {'TLS >= 1.2 (conexión actual)': True, 'No acepta TLS 1.0/1.1': False, 'Certificado vigente': False, 'Cadena de confianza (no autofirmado)': False, 'Nombre coincide (lab.internal)': True}
- **Veredicto**: FALLA

## Alertas
- (ninguna)

## Herramientas y versiones
- python: 3.12.7
- so: Linux 7.0.0-44-generic
- tcpdump: tcpdump version 4.99.4
- ip: ip utility, iproute2-6.1.0, libbpf 1.3.0
- nft: nftables v1.0.9 (Old Doc Yak #3)
- openssl: OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
- tshark: TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).
