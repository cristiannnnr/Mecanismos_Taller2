# Caso 2 — DNS tunneling: salida encubierta por UDP/53

## Objetivo y componentes

Detectar un túnel DNS en vivo: consultas TXT con etiquetas Base64 largas y de
alta entropía contra un resolver real de laboratorio.

```mermaid
flowchart LR
  ana["lab-analyst"] -->|TXT base64 . exfil-test.lab.internal| sw(("lab-sw: span"))
  sw --> dns["lab-dns :53 (resolver)"]
  sw --> cap["captura → detector LAB-02"]
```

## Elaboración paso a paso

1. **Línea base**: `netlab.services.dns_server` activo; consultas benignas (A,
   nombres cortos) desde el analista.
2. **Evento**: `netlab.tools.dns_gen --mode tunnel` envía consultas TXT cuyas
   etiquetas son Base64 de datos, bajo un único dominio base.
3. **Mitigación**: `nft` limita la tasa de UDP/53 (RRL) y se fuerza el resolver
   autorizado.
4. **Verificación**: el detector mide longitud, entropía, tasa y proporción TXT.

## Anatomía del protocolo

Una consulta DNS lleva un nombre dividido en etiquetas (≤ 63 bytes). Un túnel
codifica datos en el subdominio (Base64), produciendo etiquetas largas y de alta
entropía, muchas consultas por segundo y tipos poco comunes (TXT, NULL).

## Parámetros y umbrales justificados

- **Etiqueta media > 25 car**, **entropía > 3,5 bits/car**, **> 80 % TXT**: la
  combinación dispara la alerta (ningún atributo basta por sí solo).
- **Dominio base único**: todas las consultas cuelgan del mismo nombre.

## Comandos y filtros de Wireshark

```
udp.port == 53 && dns
dns.qry.name contains "exfil-test"
```
```
ip netns exec lab-sw tcpdump -Z root -ni span udp port 53
```

## Resultados esperados

Etiquetas de ~36 caracteres, entropía ≈ 4,3 bits/car, mayoría TXT, un solo
dominio base. El tráfico benigno (nombres de 3–6 car, tipo A) no dispara la
alerta. En el PCAP del informe: 847 TXT, 418/min, 4,35 bits/car, 256 etiquetas.

## Falsos positivos y límites

Telemetría, antivirus o CDN usan subdominios dinámicos legítimos. Sin respuestas
en la captura no se afirma nada sobre el canal de retorno.

## Controles

Forzar resolvers autorizados, registrar consultas, filtrado DNS y RRL;
investigar el host de origen antes de bloquear.

## Preguntas de análisis

- **¿Por qué UDP sin conexión no implica malicia?** DNS usa UDP por eficiencia;
  casi todo el DNS es legítimo. La anomalía está en los atributos, no en el
  protocolo.
- **¿Qué atributos distinguen una anomalía?** Longitud y entropía de etiqueta,
  proporción de TXT/NULL, tasa por cliente, nº de subdominios y uso del resolver
  autorizado.

## Alcance ético

Solo nombres de prueba bajo zonas del lab; el resolver no es recursivo ni
público. Tráfico acotado por el `guard`.
