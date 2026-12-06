from __future__ import annotations

import argparse
import socket
import struct


HOST = "127.0.0.1"
PORT = 15353
ZONE_NAME = "demo.test"
ZONE_ADDRESS = "192.0.2.10"
TYPE_NAMES = {1: "A", 28: "AAAA"}


def parse_question(packet: bytes) -> tuple[str, int, int, int, bytes]:
    if len(packet) < 12:
        raise ValueError("DNS packet is shorter than its header")

    transaction_id, flags, question_count = struct.unpack_from("!HHH", packet)
    if flags & 0x8000 or question_count != 1:
        raise ValueError("Expected one DNS query question")

    offset = 12
    labels: list[str] = []
    while True:
        if offset >= len(packet):
            raise ValueError("Incomplete DNS name")
        label_length = packet[offset]
        offset += 1
        if label_length == 0:
            break
        if label_length & 0xC0 or label_length > 63:
            raise ValueError("Unsupported DNS name encoding")
        label_end = offset + label_length
        if label_end > len(packet):
            raise ValueError("Incomplete DNS label")
        labels.append(packet[offset:label_end].decode("ascii").lower())
        offset = label_end

    if offset + 4 > len(packet):
        raise ValueError("Incomplete DNS question")
    query_type, query_class = struct.unpack_from("!HH", packet, offset)
    question_end = offset + 4
    return (
        ".".join(labels),
        query_type,
        query_class,
        flags,
        packet[12:question_end],
    )


def make_response(
    packet: bytes,
    query_name: str,
    query_type: int,
    query_class: int,
    query_flags: int,
    question: bytes,
) -> tuple[bytes, str]:
    answer_matches = (
        query_name == ZONE_NAME
        and query_type == 1
        and query_class == 1
    )
    response_code = 0 if answer_matches else 5
    response_flags = (
        0x8000
        | (0x0400 if answer_matches else 0)
        | (query_flags & 0x0100)
        | response_code
    )
    answer_count = 1 if answer_matches else 0
    header = struct.pack(
        "!HHHHHH",
        struct.unpack_from("!H", packet)[0],
        response_flags,
        1,
        answer_count,
        0,
        0,
    )
    answer = b""
    result = "REFUSED"
    if answer_matches:
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 30, 4)
            + socket.inet_aton(ZONE_ADDRESS)
        )
        result = ZONE_ADDRESS
    return header + question + answer, result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Loopback-only DNS demo for demo.test (no recursion)"
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="answer one query and exit",
    )
    args = parser.parse_args()

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_socket:
        dns_socket.bind((HOST, PORT))
        print(
            f"DNS demo listening on {HOST}:{PORT}; "
            f"{ZONE_NAME} A -> {ZONE_ADDRESS}; recursion disabled",
            flush=True,
        )
        while True:
            packet, client_address = dns_socket.recvfrom(512)
            if client_address[0] != HOST:
                continue
            try:
                query_name, query_type, query_class, flags, question = parse_question(packet)
            except (UnicodeDecodeError, ValueError):
                print("Ignored malformed DNS query", flush=True)
                continue

            response, result = make_response(
                packet,
                query_name,
                query_type,
                query_class,
                flags,
                question,
            )
            dns_socket.sendto(response, client_address)
            type_name = TYPE_NAMES.get(query_type, str(query_type))
            print(
                f"query={query_name} type={type_name} "
                f"client={client_address[0]} result={result} "
                f"response_bytes={len(response)}",
                flush=True,
            )
            if args.once:
                return


if __name__ == "__main__":
    main()
