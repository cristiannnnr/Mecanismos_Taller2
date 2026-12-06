from __future__ import annotations

import socket
import time
from datetime import datetime, timezone


PACKET_COUNT = 5
INTERVAL_SECONDS = 1.0
SOCKET_TIMEOUT_SECONDS = 2.0


def main() -> None:
    request_bytes_total = 0
    response_bytes_total = 0
    matched_responses = 0

    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as responder,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
    ):
        responder.bind(("127.0.0.1", 0))
        client.bind(("127.0.0.1", 0))
        responder.settimeout(SOCKET_TIMEOUT_SECONDS)
        client.settimeout(SOCKET_TIMEOUT_SECONDS)
        destination = responder.getsockname()

        print(
            f"Demo UDP local: destino=127.0.0.1:{destination[1]}, "
            f"cantidad={PACKET_COUNT}, intervalo={INTERVAL_SECONDS:.1f}s"
        )
        print("No se envía tráfico DNS/NTP ni paquetes a otros equipos.")

        for sequence in range(PACKET_COUNT):
            request = b"Q" + bytes([sequence])
            client.sendto(request, destination)
            received_request, client_address = responder.recvfrom(32)

            if client_address[0] != "127.0.0.1" or received_request != request:
                raise RuntimeError("La solicitud local no coincide con lo enviado")

            response = b"R" + received_request[1:]
            responder.sendto(response, client_address)
            received_response, responder_address = client.recvfrom(32)

            if responder_address != destination or received_response != response:
                raise RuntimeError("La respuesta no coincide con el intercambio local")

            request_bytes_total += len(request)
            response_bytes_total += len(received_response)
            matched_responses += 1
            timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            ratio = len(received_response) / len(request)
            print(
                f"{timestamp} solicitud={len(request)}B "
                f"respuesta={len(received_response)}B "
                f"correlacionada=sí factor={ratio:.2f}x"
            )

            if sequence + 1 < PACKET_COUNT:
                time.sleep(INTERVAL_SECONDS)

    total_ratio = response_bytes_total / request_bytes_total
    print(
        f"Resumen: solicitudes={PACKET_COUNT}, respuestas={matched_responses}, "
        f"sin_correlación=0, bytes_solicitud={request_bytes_total}, "
        f"bytes_respuesta={response_bytes_total}, factor={total_ratio:.2f}x"
    )
    print("Resultado: patrón local legítimo; no es una prueba de amplificación.")


if __name__ == "__main__":
    main()
