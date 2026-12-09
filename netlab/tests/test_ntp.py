"""Pruebas del intercambio NTP normal y de las restricciones del servidor demo."""
from __future__ import annotations

import unittest
import socket
from unittest.mock import Mock, patch

from ..net.ntp import (
    CLIENT_MODE,
    PACKET_SIZE,
    SERVER_MODE,
    is_server_response,
    make_client_request,
    make_server_response,
)
from ..tools.ntp_probe import probe


class TestNtpPackets(unittest.TestCase):
    def test_standard_exchange_is_correlated_and_same_size(self):
        request = make_client_request(unix_time=1_700_000_000.25)
        response = make_server_response(request, unix_time=1_700_000_001.5)

        self.assertEqual(len(request), PACKET_SIZE)
        self.assertEqual(len(response), PACKET_SIZE)
        self.assertEqual(request[0] & 0x07, CLIENT_MODE)
        self.assertEqual(response[0] & 0x07, SERVER_MODE)
        self.assertEqual(response[24:32], request[40:48])
        self.assertTrue(is_server_response(response, request))

    def test_server_ignores_short_and_non_client_packets(self):
        request = make_client_request(unix_time=1_700_000_000.0)
        control = bytearray(request)
        control[0] = (4 << 3) | 6
        unsupported_version = bytearray(request)
        unsupported_version[0] = (2 << 3) | CLIENT_MODE

        self.assertIsNone(make_server_response(request[:47]))
        self.assertIsNone(make_server_response(bytes(control)))
        self.assertIsNone(make_server_response(bytes(unsupported_version)))

    def test_response_validation_rejects_bad_correlation(self):
        request = make_client_request(unix_time=1_700_000_000.0)
        response = bytearray(make_server_response(request, unix_time=1_700_000_001.0))
        response[24] ^= 0x01

        self.assertFalse(is_server_response(bytes(response), request))
        self.assertFalse(is_server_response(bytes(response[:47]), request))

    def test_probe_can_continue_when_rate_limiter_drops_requests(self):
        client = Mock()
        client.__enter__ = Mock(return_value=client)
        client.__exit__ = Mock(return_value=False)
        client.recvfrom.side_effect = socket.timeout
        with (
            patch("netlab.tools.ntp_probe.guard.require_lab_namespace"),
            patch("netlab.tools.ntp_probe.guard.check_destination"),
            patch("netlab.tools.ntp_probe.guard.check_rate"),
            patch("netlab.tools.ntp_probe.socket.socket", return_value=client),
            patch("netlab.tools.ntp_probe.time.monotonic", return_value=1.0),
            patch("netlab.tools.ntp_probe.time.sleep"),
        ):
            sent, received = probe("192.168.50.53", count=2, rate=20.0, allow_loss=True)
        self.assertEqual((sent, received), (2, 0))
        self.assertEqual(client.sendto.call_count, 2)

    def test_probe_still_fails_on_missing_response_without_allow_loss(self):
        client = Mock()
        client.__enter__ = Mock(return_value=client)
        client.__exit__ = Mock(return_value=False)
        client.recvfrom.side_effect = socket.timeout
        with (
            patch("netlab.tools.ntp_probe.guard.require_lab_namespace"),
            patch("netlab.tools.ntp_probe.guard.check_destination"),
            patch("netlab.tools.ntp_probe.guard.check_rate"),
            patch("netlab.tools.ntp_probe.socket.socket", return_value=client),
            patch("netlab.tools.ntp_probe.time.monotonic", return_value=1.0),
            patch("netlab.tools.ntp_probe.time.sleep"),
        ):
            with self.assertRaisesRegex(RuntimeError, "sin respuesta NTP"):
                probe("192.168.50.53", count=1, rate=2.0)


if __name__ == "__main__":
    unittest.main()
