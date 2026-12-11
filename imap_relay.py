#!/usr/bin/env python3

import asyncio
import base64
import binascii
import logging
import ssl
import struct

# =========================
# Configuration
# =========================

HOST = "0.0.0.0"
PORT = 143

AUTH_RELAY_HOST = "127.0.0.1"
AUTH_RELAY_PORT = 6666
AUTH_RELAY_CONNECT_TIMEOUT = 10.0
AUTH_RELAY_READ_TIMEOUT = 2.0

CERT_FILE = "server.crt"
KEY_FILE = "server.key"

# =========================
# Logging
# =========================

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)

log = logging.getLogger("imap")

# =========================
# TLS configuration
# =========================

ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
ssl_context.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)


# =========================
# Raw NTLM relay helpers
# =========================

async def open_raw_relay():
    return await asyncio.wait_for(
        asyncio.open_connection(AUTH_RELAY_HOST, AUTH_RELAY_PORT),
        timeout=AUTH_RELAY_CONNECT_TIMEOUT,
    )


async def send_recv_framed(
    relay_reader: asyncio.StreamReader,
    relay_writer: asyncio.StreamWriter,
    raw_bytes: bytes,
    read_timeout: float = AUTH_RELAY_READ_TIMEOUT,
) -> tuple[bytes, bool]:
    framed = struct.pack("h", len(raw_bytes)) + raw_bytes
    relay_writer.write(framed)
    await relay_writer.drain()

    try:
        hdr = await asyncio.wait_for(relay_reader.readexactly(2), timeout=read_timeout)
        (resp_len,) = struct.unpack("h", hdr)
        if resp_len <= 0:
            return b"", False
        payload = await asyncio.wait_for(
            relay_reader.readexactly(resp_len), timeout=read_timeout
        )
        return payload, False
    except asyncio.IncompleteReadError:
        return b"", True
    except asyncio.TimeoutError:
        return b"", False


async def close_relay(relay_writer: asyncio.StreamWriter | None) -> None:
    if relay_writer is None or relay_writer.is_closing():
        return
    relay_writer.close()
    try:
        await relay_writer.wait_closed()
    except (ConnectionResetError, BrokenPipeError):
        pass


async def handle_sasl_token(
    b64_token: str,
    tag: str,
    relay_reader: asyncio.StreamReader,
    relay_writer: asyncio.StreamWriter,
    step: int,
    peer,
) -> tuple[str, int | None, bool]:
    """
    Process one base64 SASL token for step 1 (Type 1 -> Type 2) or step 2 (Type 3 -> result).
    Returns (imap_response, next_step_or_none, mark_authenticated).
    """
    try:
        raw_token = base64.b64decode(b64_token, validate=True)
        log.debug(
            "Decoded SASL step=%d token (%d bytes) from %s",
            step,
            len(raw_token),
            peer,
        )

        if step == 1:
            log.debug("STEP 1 outgoing token (%d bytes): %s", len(raw_token), raw_token.hex())
            chal_bytes, at_eof = await send_recv_framed(
                relay_reader, relay_writer, raw_token
            )
            if chal_bytes:
                chal_b64 = base64.b64encode(chal_bytes).decode("ascii")
                return f"+ {chal_b64}\r\n", 2, False

            log.warning(
                "Empty Type 2 response from %s:%d for %s (at_eof=%s)",
                AUTH_RELAY_HOST,
                AUTH_RELAY_PORT,
                peer,
                at_eof,
            )
            return f"{tag} NO Empty challenge from relay\r\n", None, False

        if step == 2:
            log.debug("STEP 2 outgoing token (%d bytes): %s", len(raw_token), raw_token.hex())
            result_bytes, at_eof = await send_recv_framed(
                relay_reader, relay_writer, raw_token
            )
            log.debug(
                "Relay Type 3 response (%d bytes, at_eof=%s) for %s: %r",
                len(result_bytes),
                at_eof,
                peer,
                result_bytes,
            )

            # Adjust this check if your relay returns a specific pass/fail byte sequence
            # rather than non-empty bytes.
            if result_bytes:
                log.info("NTLM authentication succeeded for %s", peer)
                return f"{tag} OK AUTHENTICATE completed\r\n", None, True

            log.info("NTLM authentication rejected for %s", peer)
            return f"{tag} NO NTLM authentication failed\r\n", None, False

        return f"{tag} BAD Unexpected authentication step\r\n", None, False

    except binascii.Error:
        return f"{tag} BAD Invalid SASL base64\r\n", None, False

    except (asyncio.TimeoutError, OSError) as exc:
        log.warning("Auth relay error for %s: %r", peer, exc)
        return f"{tag} NO Authentication backend unavailable\r\n", None, False


# =========================
# IMAP client handler
# =========================

async def handle_client(reader, writer):
    peer = writer.get_extra_info("peername")
    log.info("New connection from %s", peer)

    tls_active = False
    authenticated = False
    auth_state = None

    try:
        writer.write(b"* OK Minimal Python IMAP server ready\r\n")
        await writer.drain()
        log.debug("Sent greeting to %s", peer)

        while True:
            line = await reader.readline()
            if not line:
                log.info("Client disconnected: %s", peer)
                break

            command = line.decode(errors="replace").strip()
            log.debug("RX [%s]: %s", peer, command)

            if not command:
                continue

            # =========================
            # SASL continuation state
            # =========================
            if auth_state is not None:
                tag = auth_state["tag"]
                relay_reader = auth_state["reader"]
                relay_writer = auth_state["writer"]
                step = auth_state["step"]

                if command == "*":
                    response = f"{tag} BAD Authentication cancelled\r\n"
                    await close_relay(relay_writer)
                    auth_state = None
                else:
                    response, next_step, auth_ok = await handle_sasl_token(
                        command, tag, relay_reader, relay_writer, step, peer
                    )
                    if auth_ok:
                        authenticated = True
                    if next_step is not None:
                        auth_state["step"] = next_step
                    else:
                        await close_relay(relay_writer)
                        auth_state = None

                writer.write(response.encode())
                await writer.drain()
                log.debug("TX [%s]: %s", peer, response.strip())
                continue

            # =========================
            # Parse IMAP command
            # =========================
            parts = command.split(" ", 2)
            if len(parts) < 2:
                log.warning("Malformed command from %s: %s", peer, command)
                response = "* BAD Malformed command\r\n"
                writer.write(response.encode())
                await writer.drain()
                continue

            tag = parts[0]
            cmd = parts[1].upper()
            args = parts[2].strip() if len(parts) > 2 else ""

            log.debug("Parsed command: tag=%s cmd=%s args=%s", tag, cmd, args)

            if cmd == "CAPABILITY":
                capabilities = "IMAP4rev1"
                if not authenticated:
                    capabilities += " AUTH=NTLM"
                if not tls_active:
                    capabilities += " STARTTLS"
                response = (
                    f"* CAPABILITY {capabilities}\r\n"
                    f"{tag} OK CAPABILITY completed\r\n"
                )

            elif cmd == "STARTTLS":
                if tls_active:
                    response = f"{tag} BAD TLS already active\r\n"
                else:
                    response = f"{tag} OK Begin TLS negotiation now\r\n"
                    writer.write(response.encode())
                    await writer.drain()

                    log.info("Starting TLS handshake with %s", peer)
                    await writer.start_tls(ssl_context)
                    tls_active = True
                    log.info("TLS handshake completed with %s", peer)
                    continue

            elif cmd == "AUTHENTICATE":
                arg_parts = args.split(None, 1)
                mechanism = arg_parts[0].upper() if arg_parts else ""
                initial_b64 = arg_parts[1].strip() if len(arg_parts) > 1 else None

                if authenticated:
                    response = f"{tag} BAD Already authenticated\r\n"
                elif not tls_active:
                    response = f"{tag} NO TLS required for authentication\r\n"
                elif mechanism != "NTLM":
                    response = f"{tag} NO Unsupported authentication mechanism\r\n"
                else:
                    log.info("NTLM authentication requested by %s", peer)
                    try:
                        relay_reader, relay_writer = await open_raw_relay()
                    except (asyncio.TimeoutError, OSError) as exc:
                        log.warning("Failed to connect to auth relay for %s: %r", peer, exc)
                        response = f"{tag} NO Authentication backend unavailable\r\n"
                    else:
                        if initial_b64:
                            response, next_step, auth_ok = await handle_sasl_token(
                                initial_b64, tag, relay_reader, relay_writer, 1, peer
                            )
                            if auth_ok:
                                authenticated = True
                            if next_step is not None:
                                auth_state = {
                                    "tag": tag,
                                    "mechanism": "NTLM",
                                    "reader": relay_reader,
                                    "writer": relay_writer,
                                    "step": next_step,
                                }
                            else:
                                await close_relay(relay_writer)
                        else:
                            auth_state = {
                                "tag": tag,
                                "mechanism": "NTLM",
                                "reader": relay_reader,
                                "writer": relay_writer,
                                "step": 1,
                            }
                            response = "+\r\n"

            elif cmd == "LOGIN":
                response = f"{tag} NO LOGIN not configured\r\n"

            elif cmd == "NOOP":
                log.info("NOOP received (authenticated=%s)", authenticated)
                response = f"{tag} OK NOOP completed\r\n"

            elif cmd == "LOGOUT":
                response = f"* BYE Logging out\r\n{tag} OK LOGOUT completed\r\n"
                writer.write(response.encode())
                await writer.drain()
                log.info("Logout: %s", peer)
                break

            else:
                log.warning("Unsupported command: %s", cmd)
                response = f"{tag} BAD Unsupported command\r\n"

            log.debug("TX [%s]: %s", peer, response.strip())
            writer.write(response.encode())
            await writer.drain()

    except (ConnectionResetError, BrokenPipeError):
        log.info("Client reset connection: %s", peer)
    except asyncio.IncompleteReadError:
        log.info("Incomplete read from: %s", peer)
    except ssl.SSLError:
        log.exception("TLS error with client %s", peer)
    except Exception:
        log.exception("Unexpected error handling client %s", peer)
    finally:
        if auth_state is not None:
            await close_relay(auth_state.get("writer"))
            auth_state = None

        log.info("Closing connection: %s", peer)
        if not writer.is_closing():
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                log.debug("Connection already closed: %s", peer)


# =========================
# Server startup
# =========================

async def main():
    log.info(
        "Starting IMAP server on %s:%d (raw NTLM relay -> %s:%d)",
        HOST,
        PORT,
        AUTH_RELAY_HOST,
        AUTH_RELAY_PORT,
    )
    server = await asyncio.start_server(
        handle_client, HOST, PORT, limit=1024 * 1024
    )
    log.info("Server ready")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Server stopped")
