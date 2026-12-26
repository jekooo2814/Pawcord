import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("pawcord_auto", ROOT / "pawcord-auto.py")
pawcord_auto = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pawcord_auto)


class VersionTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(pawcord_auto.parse_phoenix_version("phoenix-2.0.102170"), (2, 0, 102170))
        self.assertEqual(pawcord_auto.parse_phoenix_version("something"), ())

    def test_latest_picks_highest_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ["phoenix-2.0.999", "phoenix-2.0.102170", "phoenix-2.0.10000"]:
                build = root / name
                build.mkdir()
                (build / "Discord.exe").write_bytes(b"")
            self.assertEqual(pawcord_auto.latest_phoenix(root).parent.name, "phoenix-2.0.102170")

    def test_latest_missing_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                pawcord_auto.latest_phoenix(Path(tmp))


class PayloadTests(unittest.TestCase):
    def make_payload(self):
        size = max(0x56E7D + 0x10, 0xD0A0 + 0x20)
        data = bytearray(size)
        data[0xD0A0:0xD0A0 + 3] = b"\x55\x41\x57"
        for off in pawcord_auto.PAYLOAD_FLAG_OFFSETS:
            data[off] = 0x02
        return bytes(data)

    def test_render_payload_patches_stub_and_flags(self):
        original = self.make_payload()
        base = 0x140000000
        primary = 0x1508CB75C
        patched = pawcord_auto.render_payload(original, primary, base)

        marker_len = len(pawcord_auto.STUB_MARKER)
        stub = patched[0xD0A0:0xD0A0 + marker_len]
        self.assertEqual(stub, pawcord_auto.STUB_MARKER)
        rva_bytes = patched[0xD0A0 + marker_len:0xD0A0 + marker_len + 4]
        self.assertEqual(rva_bytes, (primary - base).to_bytes(4, "little"))
        self.assertEqual(patched[0xD0A0 + marker_len + 4], 0xC3)
        for off in pawcord_auto.PAYLOAD_FLAG_OFFSETS:
            self.assertEqual(patched[off], 0x01)

        # Re-rendering with a new offset must only rewrite the RVA field.
        primary2 = 0x150863261
        again = pawcord_auto.render_payload(patched, primary2, base)
        self.assertEqual(again[0xD0A0 + marker_len:0xD0A0 + marker_len + 4],
                         (primary2 - base).to_bytes(4, "little"))
        self.assertEqual(pawcord_auto.render_payload(again, primary2, base), again)

    def test_render_payload_rejects_unknown_layout(self):
        data = bytes(max(0x56E7D + 0x10, 0xD0A0 + 0x20))
        with self.assertRaises(RuntimeError):
            pawcord_auto.render_payload(data, 0x1508CB75C, 0x140000000)

    def test_render_payload_rejects_short_file(self):
        with self.assertRaises(ValueError):
            pawcord_auto.render_payload(b"\0" * 16, 0x1508CB75C, 0x140000000)

    def test_render_payload_finds_marker_anywhere(self):
        data = bytearray(max(0x56E7D + 0x10, 0x20000))
        offset = 0x1BE61
        data[offset:offset + len(pawcord_auto.STUB_MARKER)] = pawcord_auto.STUB_MARKER
        data[offset + len(pawcord_auto.STUB_MARKER) + 4] = 0xC3
        primary = 0x1508CB75C
        patched = pawcord_auto.render_payload(bytes(data), primary, 0x140000000)
        marker_len = len(pawcord_auto.STUB_MARKER)
        self.assertEqual(patched[offset + marker_len:offset + marker_len + 4],
                         (primary - 0x140000000).to_bytes(4, "little"))
        self.assertEqual(patched[offset + marker_len + 4], 0xC3)


class HelperTests(unittest.TestCase):
    def test_va_to_file_off(self):
        sections = [(".text", 0x1000, 0x1000, 0x400, 0x1000, True)]
        self.assertEqual(
            pawcord_auto.va_to_file_off(sections, 0x140000000, 0x140001234),
            0x634,
        )

    def test_atomic_write_replaces_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "file.bin"
            target.write_bytes(b"old")
            pawcord_auto.atomic_write(target, b"new")
            self.assertEqual(target.read_bytes(), b"new")


if __name__ == "__main__":
    unittest.main()
