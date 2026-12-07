# Ficha de hallazgo — caso3

  Identificador         : CASO-03-VIVO
  Fecha/hora            : 2026-12-06T17:47:38-05:00
  Origen/destino        : lab-analyst 192.168.50.10 → lab-web 192.168.50.20 (inventario autorizado)
  Observación           : 10 servicios expuestos; críticos (riesgo≥16): [21, 23, 80, 8080]; FTP/Telnet en texto claro.
  Hipótesis             : Servicios heredados sin necesidad operativa, con cifrado ausente o versiones con CVE.
  Alternativas benignas : Servicios legítimos; estar en escucha no implica ser alcanzable si el firewall filtra.
  Validación            : Inventario por conexión y banner; matriz impacto×probabilidad; captura de credenciales en claro.
  Severidad             : Media-alta: exposición con riesgo priorizable.
  Acción                : Cerrar FTP/Telnet/consola, atar servicios locales a loopback, preferir SFTP/HTTPS, MFA y parcheo.
  Integridad            : (pendiente: se completa al cerrar la evidencia)

## Métricas medidas en vivo

- **Puertos abiertos (antes)**: [21, 22, 23, 25, 80, 443, 445, 3306, 8080, 8443]
- **Puertos abiertos (después)**: [22, 25, 80, 443, 445, 3306, 8443]
- **Riesgo por puerto (I×P)**: {21: 25, 22: 2, 23: 20, 25: 9, 80: 16, 443: 4, 445: 9, 3306: 12, 8080: 16, 8443: 4}
- **Servicios críticos (≥16)**: [21, 23, 80, 8080]
- **Banners**: {21: '220 (vsFTPd 2.3.4)', 22: 'SSH-2.0-OpenSSH_9.6', 23: 'ÿý\x18Ubuntu 24.04 LTS\r\nlogin:', 25: '220 lab.internal ESMTP Postfix', 80: 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (', 443: 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (', 445: 'SMB 4.17', 3306: 'J\x00\x00\x00\n8.0.32-lab\x00', 8080: 'HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1', 8443: 'HTTP/1.1 200 OK\r\nServer: Tomcat 9.0.70'}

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
