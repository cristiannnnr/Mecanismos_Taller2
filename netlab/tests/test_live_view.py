"""Visores externos en vivo: tcpdump/tshark/Wireshark alimentados por un PCAP que crece."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from .. import config
from ..capture import live_view
from ..net import PcapReader, PcapWriter, decode
from ..net.pcap import MAGIC_US
from .util import evidence_available


class TestPlanViewer(unittest.TestCase):
    def test_tcpdump_reads_stdin_file_mode(self):
        v = live_view.plan_viewer("tcpdump")
        self.assertEqual(v.argv[0], "tcpdump")
        self.assertEqual(v.argv[-2:], ["-r", "-"])
        self.assertIn("-l", v.argv)           # salida por línea: es lo que lo hace "en vivo"

    def test_tshark_avoids_dumpcap(self):
        """'-i -' pasa por dumpcap y falla sin el grupo wireshark; '-r -' no."""
        with mock.patch.object(live_view, "which", return_value="/usr/bin/tshark"):
            v = live_view.plan_viewer("tshark")
        self.assertIn("-r", v.argv)
        self.assertNotIn("-i", v.argv)

    def test_wireshark_live_when_dumpcap_allowed(self):
        with mock.patch.object(live_view, "which", return_value="/usr/bin/wireshark"), \
             mock.patch.object(live_view, "gui_available", return_value=True), \
             mock.patch.object(live_view, "dumpcap_usable", return_value=True):
            v = live_view.plan_viewer("wireshark")
        self.assertTrue(v.live)
        self.assertEqual(v.argv[:4], ["wireshark", "-k", "-i", "-"])

    def test_wireshark_without_group_falls_back_to_final_file_and_explains(self):
        pcap = Path("/tmp/x.pcap")
        with mock.patch.object(live_view, "which", return_value="/usr/bin/wireshark"), \
             mock.patch.object(live_view, "gui_available", return_value=True), \
             mock.patch.object(live_view, "dumpcap_usable", return_value=False):
            v = live_view.plan_viewer("wireshark", final_pcap=pcap)
        self.assertFalse(v.live)
        self.assertEqual(v.argv[:2], ["wireshark", "-r"])      # modo archivo: no usa dumpcap
        self.assertIn(str(pcap), v.argv)
        text = " ".join(v.messages)
        self.assertIn("grupo 'wireshark'", text)
        self.assertIn("usermod -aG wireshark", text)           # el arreglo exacto

    def test_wireshark_without_display(self):
        with mock.patch.object(live_view, "which", return_value="/usr/bin/wireshark"), \
             mock.patch.object(live_view, "gui_available", return_value=False):
            v = live_view.plan_viewer("wireshark")
        self.assertEqual(v.argv, [])
        self.assertIn("pantalla", " ".join(v.messages))

    def test_missing_binary_is_reported_not_raised(self):
        with mock.patch.object(live_view, "which", return_value=None):
            for kind in ("tcpdump", "tshark", "wireshark"):
                v = live_view.plan_viewer(kind)
                self.assertEqual(v.argv, [], kind)
                self.assertTrue(v.messages, kind)

    def test_unknown_viewer(self):
        with self.assertRaises(ValueError):
            live_view.plan_viewer("nope")


class TestFindBinaryVsWhich(unittest.TestCase):
    def test_find_binary_sees_non_executable_file(self):
        """Regresión: 'dumpcap' existe pero no es ejecutable por el usuario; which() lo oculta."""
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "fakecap"
            fake.write_text("#!/bin/sh\n")
            fake.chmod(0o640)  # sin bit de ejecución para el usuario
            with mock.patch.dict("os.environ", {"PATH": d}):
                self.assertIsNone(shutil.which("fakecap"))
                self.assertEqual(live_view.find_binary("fakecap"), str(fake))


class TestFileTailFeeder(unittest.TestCase):
    def test_streams_a_file_while_it_grows_and_closes_on_finish(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "grow.bin"
            out = Path(d) / "out.bin"
            sink = open(out, "wb")
            feeder = live_view.FileTailFeeder(src, sink, wait_for_file=5.0, poll=0.01)
            feeder.start()                       # el archivo aún no existe: debe esperar
            time.sleep(0.1)
            with open(src, "wb", buffering=0) as fh:
                fh.write(b"AAAA")
                time.sleep(0.15)
                self.assertEqual(out.read_bytes(), b"AAAA", "no reenvió en vivo, solo al final")
                fh.write(b"BBBB")
            feeder.finish()
            feeder.join(timeout=3)
            self.assertFalse(feeder.is_alive())
            self.assertEqual(out.read_bytes(), b"AAAABBBB")

    def test_gives_up_if_file_never_appears(self):
        with tempfile.TemporaryDirectory() as d:
            sink = open(Path(d) / "o", "wb")
            f = live_view.FileTailFeeder(Path(d) / "nunca", sink, wait_for_file=0.2, poll=0.02)
            f.start()
            f.join(timeout=2)
            self.assertFalse(f.is_alive())
            self.assertTrue(sink.closed)


@unittest.skipUnless(shutil.which("tcpdump"), "requiere tcpdump")
@unittest.skipUnless(evidence_available("caso1"), "requiere evidencias/")
class TestLiveViewerEndToEnd(unittest.TestCase):
    def test_tcpdump_prints_packets_as_the_capture_is_written(self):
        """Simula al agente: escribe un PCAP paquete a paquete (flush) y comprueba que
        tcpdump imprime las líneas ANTES de que el archivo termine, no todas al final."""
        src = config.EVIDENCIAS / config.GOLDEN["caso7"]["pcap"]
        with PcapReader(src) as r:
            frames = [p.data for _, p in zip(range(40), r)]

        with tempfile.TemporaryDirectory() as d:
            pcap = Path(d) / "capture.pcap"
            outfile = Path(d) / "viewer.out"
            viewer = live_view.plan_viewer("tcpdump")
            with open(outfile, "wb") as out:
                lv = live_view.LiveViewer(viewer, pcap, stdout=out)
                lv.start()
                seen_midway = {"n": -1}

                def write_capture():
                    with PcapWriter(pcap, live=True) as w:
                        for i, data in enumerate(frames):
                            w.write(data, 1000.0 + i * 0.001)
                            if i == 19:
                                time.sleep(0.8)   # pausa a mitad: ¿ya se ve lo anterior?
                                seen_midway["n"] = outfile.read_text(errors="replace").count("ICMP echo request")
                t = threading.Thread(target=write_capture)
                t.start()
                t.join(timeout=20)
                lv.stop()
            final = outfile.read_text(errors="replace").count("ICMP echo request")
        self.assertEqual(final, 40, "tcpdump no vio todos los paquetes")
        self.assertGreaterEqual(seen_midway["n"], 15,
                                "los paquetes no llegaron en vivo (solo aparecieron al final)")


@unittest.skipUnless(shutil.which("tshark"), "requiere tshark")
@unittest.skipUnless(evidence_available("caso1"), "requiere evidencias/")
class TestTsharkParity(unittest.TestCase):
    """Con Wireshark/tshark instalado, el motor de filtros propio coincide con el real."""

    CASES = [
        ("caso1", ["tcp.flags.syn==1 && tcp.flags.ack==0", "tcp.flags.syn==1 && tcp.flags.ack==1"]),
        ("caso2", ["udp.port==53 && dns", 'dns.qry.name contains "exfil-test"']),
        ("caso5", ["tcp.flags.reset==1", "ip.src==192.168.50.1"]),
        ("caso7", ["icmp.type==8", "icmp.type==0"]),
    ]

    def test_filter_counts_match_tshark(self):
        from ..core.filters import compile_filter
        from ..core.replay import collect_events

        for case, filters in self.CASES:
            pcap = config.EVIDENCIAS / config.GOLDEN[case]["pcap"]
            events = collect_events(case)
            for expr in filters:
                mine = sum(1 for e in events if compile_filter(expr).matches(e))
                res = subprocess.run(["tshark", "-r", str(pcap), "-Y", expr, "-T", "fields",
                                      "-e", "frame.number"], capture_output=True, text=True)
                theirs = len([ln for ln in res.stdout.splitlines() if ln.strip()])
                self.assertEqual(mine, theirs, f"{case}: {expr}")


class TestPcapWriterLive(unittest.TestCase):
    def test_header_and_packets_visible_without_closing(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.pcap"
            with PcapWriter(path, live=True) as w:
                self.assertEqual(path.stat().st_size, 24, "la cabecera global debe estar en disco al abrir")
                w.write(b"\x00" * 60, 1.0)
                self.assertEqual(path.stat().st_size, 24 + 16 + 60, "el paquete no se volcó con live=True")

    def test_non_live_buffers(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.pcap"
            with PcapWriter(path) as w:
                w.write(b"\x00" * 60, 1.0)
                self.assertLess(path.stat().st_size, 24 + 16 + 60)  # aún en el búfer


if __name__ == "__main__":
    unittest.main()
