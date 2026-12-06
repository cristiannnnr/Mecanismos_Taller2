# Caso 3 — Exposición de servicios HTTP, FTP y heredados

## Objetivo y componentes

Inventariar los servicios expuestos del servidor, priorizar su riesgo y verificar
la remediación con un antes/después.

```mermaid
flowchart LR
  ana["lab-analyst (inventario)"] --> sw(("lab-sw: span"))
  sw --> web["lab-web: FTP/Telnet/HTTP/MySQL/Tomcat…"]
  sw --> cap["captura (credenciales en claro)"]
```

## Elaboración paso a paso

1. **Inventario**: `netlab.tools.inventory` conecta a cada puerto, captura el
   banner y calcula la matriz de riesgo (impacto × probabilidad).
2. **Credenciales en claro**: intentos de login FTP (`USER`/`PASS`) visibles en
   la captura.
3. **Mitigación**: `nft` cierra FTP (21), Telnet (23) y la consola (8080).
4. **Verificación**: el reinventario confirma que esos puertos ya no responden.

## Anatomía del protocolo

Un puerto en escucha anuncia un servicio con su banner (versión incluida). FTP y
Telnet transmiten credenciales en texto claro; HTTP sin TLS expone el contenido.
El banner permite inferir versión y, con ella, CVE conocidos.

## Parámetros y umbrales justificados

- **Riesgo = impacto × probabilidad (1–5)**; crítico si ≥ 16.
- Versiones elegidas por tener CVE públicos (vsftpd 2.3.4, Apache 2.4.49): sirven
  para razonar el riesgo, no son servicios vulnerables reales.

## Comandos y filtros de Wireshark

```
ip.dst == 192.168.50.20
tcp.port == 21        (FTP)
ftp.request.command == "PASS"
```
```
ip netns exec lab-web ss -tlnp        inventario local del servidor
```

## Resultados esperados

10 servicios con banner; críticos (riesgo ≥ 16): 21, 23, 80, 8080. Tras la
mitigación, 21/23/8080 dejan de responder; el resto sigue. Equivale al inventario
real del informe (`ss -tlnp`) más el escenario de servidor heredado.

## Falsos positivos y límites

Estar en escucha no implica ser alcanzable si el firewall filtra. El banner puede
estar falseado; la versión debe confirmarse.

## Controles

Cerrar servicios sin responsable, atar a loopback lo local, preferir SFTP/HTTPS,
MFA y parcheo; cuentas de mínimo privilegio.

## Preguntas de análisis

- **¿Cómo se prioriza un puerto abierto?** Por necesidad operativa,
  alcanzabilidad, explotabilidad y qué protege; con ello se arma la matriz.
- **¿Exposición vs vulnerabilidad vs explotación?** Exponer es escuchar en una
  interfaz; vulnerabilidad es un defecto; explotación es aprovecharlo. Una no
  implica la siguiente.

## Alcance ético

Inventario autorizado de alcance limitado contra el servidor del lab; banners
benignos sin puerta trasera real. Nada se sondea fuera del lab.
