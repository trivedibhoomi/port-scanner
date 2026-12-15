import socket
import threading
import unittest

from scanner import parse_ports, scan


class ParsePortsTests(unittest.TestCase):
    def test_single(self):
        self.assertEqual(parse_ports("80"), [80])

    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_deduplicates(self):
        self.assertEqual(parse_ports("80,80,79-80"), [79, 80])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_bad_range(self):
        with self.assertRaises(ValueError):
            parse_ports("200-100")


class ScanTests(unittest.TestCase):
    def test_detects_open_port(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        threading.Thread(target=server.accept, daemon=True).start()
        try:
            results = scan("127.0.0.1", [port], timeout=1, threads=1, banner=False)
            self.assertEqual([r["port"] for r in results], [port])
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
