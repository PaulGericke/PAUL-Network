"""Gateway-side tests: does the node accept what the Cardputer sends?

Run:  PAUL_REPO=/path/to/PAUL-Network python3 -m unittest gateway/tests/test_handheld.py
The vectors are the same ones the firmware reproduces in its boot self-test.
"""
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path(os.environ.get("PAUL_REPO", "PAUL-Network")) / "node"))
sys.path.insert(0, str(HERE.parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
import messenger  # noqa: E402
import protocol  # noqa: E402
import mapper  # noqa: E402

SEED_A = bytes(range(1, 33))     # handheld
SEED_B = bytes(range(101, 133))  # gateway
TS = 1796112000


class HandheldTest(unittest.TestCase):
    def setUp(self):
        self.a = Ed25519PrivateKey.from_private_bytes(SEED_A)
        self.b = Ed25519PrivateKey.from_private_bytes(SEED_B)
        self.pub_a = protocol.public_key_bytes(self.a)
        self.pub_b = protocol.public_key_bytes(self.b)
        self.id_a = messenger.node_id(self.pub_a)
        self.id_b = messenger.node_id(self.pub_b)
        self.tmp = tempfile.TemporaryDirectory()
        self.data = self.tmp.name
        messenger.migrate(self.data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_intro_then_encrypted_message(self):
        # 1) PM1 key intro (ACK kind, empty body): gateway learns the key, drops content
        pm1 = messenger.make_frame(self.a, self.pub_a, self.id_b, "0102030405060708", TS, b"", ack=True)
        msg = messenger.parse_frame(pm1, self.id_b, self.data, now=TS, private=self.b)
        self.assertFalse(msg["encrypted"])
        messenger.remember_peer_key(self.data, msg["sender"], msg["public_raw"])
        # 2) PM3 text from the handheld decrypts on the gateway
        pm3 = messenger.make_secure_frame(self.a, self.pub_a, self.pub_b, self.id_b, "0a0b0c0d0e0f1011",
                                          TS + 5, "Hallo PAUL".encode())
        msg = messenger.parse_frame(pm3, self.id_b, self.data, now=TS + 5, private=self.b)
        self.assertTrue(msg["encrypted"])
        self.assertEqual(msg["text"], "Hallo PAUL")
        self.assertEqual(msg["sender"], self.id_a)

    def test_pm3_without_intro_is_rejected(self):
        pm3 = messenger.make_secure_frame(self.a, self.pub_a, self.pub_b, self.id_b, "0a0b0c0d0e0f1011", TS, b"x")
        with self.assertRaises(ValueError):
            messenger.parse_frame(pm3, self.id_b, self.data, now=TS, private=self.b)

    def test_mapper_frame_roundtrip(self):
        body = (mapper.MAGIC + bytes([1]) + bytes.fromhex(self.id_a)
                + struct.pack(">IIiihBBbB", 7, TS, 513_400_000, 123_700_000, 118, 9, 11, 12, 1))
        frame = body + self.a.sign(body)
        self.assertEqual(len(frame), mapper.FRAME_SIZE)
        self.assertTrue(mapper.is_frame(frame))
        # Old node code paths must ignore it
        self.assertFalse(messenger.is_frame(frame))
        info = mapper.verify(frame, self.pub_a)
        self.assertAlmostEqual(info["latitude"], 51.34)
        self.assertEqual(info["satellites"], 11)
        packet = {"freq": 868.1, "datr": "SF8BW125", "rssi": -97, "lsnr": 6.5}
        obs = mapper.signed_observation(self.b, self.pub_b, self.id_b, "001616fffe32eca5", "1.0.4",
                                        frame, packet, TS + 1)
        sig = obs.pop("signature")
        protocol.verify_json_signature(obs["public_key"], sig, obs)
        self.assertEqual(obs["mapper"], self.id_a)

    def test_tampered_mapper_frame_fails(self):
        body = (mapper.MAGIC + bytes([1]) + bytes.fromhex(self.id_a)
                + struct.pack(">IIiihBBbB", 7, TS, 513_400_000, 123_700_000, 118, 9, 11, 12, 1))
        frame = bytearray(body + self.a.sign(body))
        frame[22] ^= 1  # shift latitude
        with self.assertRaises(Exception):
            mapper.verify(bytes(frame), self.pub_a)


    def _pmp(self, seq=7):
        body = (mapper.MAGIC + bytes([1]) + bytes.fromhex(self.id_a)
                + struct.pack(">IIiihBBbB", seq, TS, 513_400_000, 123_700_000, 118, 9, 11, 12, 1))
        return body + self.a.sign(body)

    def test_ack_frame_roundtrip(self):
        f = mapper.make_ack_frame(self.id_b, self.id_a, 7, -98.4, 4.5)
        self.assertEqual(len(f), mapper.ACK_SIZE)
        self.assertTrue(mapper.is_frame(f) is False)  # PMA is not a PMP frame
        info = mapper.parse_ack_frame(f)
        self.assertEqual((info["node"], info["mapper"], info["sequence"], info["rssi"], info["snr"]),
                         (self.id_b, self.id_a, 7, -98, 4.5))



if __name__ == "__main__":
    unittest.main()
