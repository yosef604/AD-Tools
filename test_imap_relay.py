import asyncio
import base64
import unittest

import imap_relay


class RelayWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None


class RelayReader:
    def __init__(self, data):
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(data)
        self.reader.feed_eof()

    def readexactly(self, size):
        return self.reader.readexactly(size)


class FrameTests(unittest.TestCase):
    def test_framed_round_trip(self):
        async def run():
            payload = b"NTLM challenge"
            reader = RelayReader(
                imap_relay.FRAME_HEADER.pack(len(payload)) + payload
            )
            writer = RelayWriter()

            result, at_eof = await imap_relay.send_recv_framed(
                reader,
                writer,
                b"NTLM request",
                1.0,
            )
            self.assertEqual(result, payload)
            self.assertFalse(at_eof)
            self.assertEqual(
                writer.data,
                imap_relay.FRAME_HEADER.pack(12) + b"NTLM request",
            )

        asyncio.run(run())

    def test_rejects_oversized_token(self):
        async def run():
            reader = RelayReader(b"")
            writer = RelayWriter()
            with self.assertRaises(ValueError):
                await imap_relay.send_recv_framed(
                    reader,
                    writer,
                    b"x" * (imap_relay.MAX_FRAME_SIZE + 1),
                    1.0,
                )

        asyncio.run(run())

    def test_invalid_base64_response(self):
        async def run():
            config = imap_relay.Config()
            state = imap_relay.AuthState(
                tag="A1",
                reader=RelayReader(b""),
                writer=RelayWriter(),
                step=1,
            )
            response, next_step, authenticated = (
                await imap_relay.handle_sasl_token(
                    "%%%not-base64%%%",
                    "A1",
                    state,
                    ("127.0.0.1", 1234),
                    config,
                    imap_relay.logging.getLogger("test"),
                )
            )
            self.assertIn("BAD Invalid SASL base64", response)
            self.assertIsNone(next_step)
            self.assertFalse(authenticated)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
