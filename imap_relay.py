#!/usr/bin/env python3

import argparse
import asyncio
import base64
import binascii
import logging
import os
import ssl
import struct
from dataclasses import dataclass
from typing import Optional


FRAME_HEADER = struct.Struct("h")
MAX_FRAME_SIZE = 32767


@dataclass(frozen=True)
class Config:
    host: str = "0.0.0.0"
    port: int = 143
    auth_relay_host: str = "127.0.0.1"
    auth_relay_port: int = 6666
    auth_relay_connect_timeout: float = 10.0
    auth_relay_read_timeout: float = 2.0
    cert_file: str = "server.crt"
    key_file: str = "server.key"
    log_level: str = "INFO"


def env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    return float(value)


def load_config() -> Config:
    return Config(
        host=os.getenv("IMAP_HOST", "0.0.0.0"),
        port=int(os.getenv("IMAP_PORT", "143")),
        auth_relay_host=os.getenv("AUTH_RELAY_HOST", "127.0.0.1"),
        auth_relay_port=int(os.getenv("AUTH_RELAY_PORT", "6666")),
        auth_relay_connect_timeout=env_float(
            "AUTH_RELAY_CONNECT_TIMEOUT", 10.0
        ),
        auth_relay_read_timeout=env_float("AUTH_RELAY_READ_TIMEOUT", 2.0),
        cert_file=os.getenv("TLS_CERT_FILE", "server.crt"),
        key_file=os.getenv("TLS_KEY_FILE", "server.key"),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
    )


@dataclass
class AuthState:
    tag: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    step: int = 1


async def open_raw_relay(config: Config) -> tuple[
    asyncio.StreamReader, asyncio.StreamWriter
]:
    return await asyncio.wait_for(
        asyncio.open_connection(config.auth_relay_host, config.auth_relay_port),
        timeout=config.auth_relay_connect_timeout,
    )


async def send_recv_framed(
    relay_reader: asyncio.StreamReader,
    relay_writer: asyncio.StreamWriter,
    raw_bytes: bytes,
    read_timeout: float,
) -> tuple[bytes, bool]:
    if len(raw_bytes) > MAX_FRAME_SIZE:
        raise ValueError("NTLM token exceeds relay frame size")

    relay_writer.write(FRAME_HEADER.pack(len(raw_bytes)) + raw_bytes)
    await relay_writer.drain()

    try:
        header = await asyncio.wait_for(
            relay_reader.readexactly(FRAME_HEADER.size),
            timeout=read_timeout,
        )
        (response_length,) = FRAME_HEADER.unpack(header)
        if response_length <= 0:
            return b"", False
        if response_length > MAX_FRAME_SIZE:
            raise ValueError("Relay response exceeds frame size")

        payload = await asyncio.wait_for(
            relay_reader.readexactly(response_length),
            timeout=read_timeout,
        )
        return payload, False
    except asyncio.IncompleteReadError:
        return b"", True


async def close_relay(writer: Optional[asyncio.StreamWriter]) -> None:
    if writer is None or writer.is_closing():
        return

    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionResetError, BrokenPipeError):
        pass


async def handle_sasl_token(
    b64_token: str,
    tag: str,
    state: AuthState,
    peer: object,
    config: Config,
    log: logging.Logger,
) -> tuple[str, Optional[int], bool]:
    """Handle an NTLM SASL Type 1 or Type 3 token."""
    try:
        if not b64_token:
            return f"{tag} BAD Missing SASL data\r\n", None, False

        raw_token = base64.b64decode(b64_token, validate=True)
        log.debug(
            "Decoded SASL step=%d token (%d bytes) from %s",
            state.step,
            len(raw_token),
            peer,
        )

        if state.step == 1:
            challenge, at_eof = await send_recv_framed(
                state.reader,
                state.writer,
                raw_token,
                config.auth_relay_read_timeout,
            )
            if challenge:
                challenge_b64 = base64.b64encode(challenge).decode("ascii")
                return f"+ {challenge_b64}\r\n", 2, False

            log.warning(
                "Empty Type 2 response from %s:%d for %s (EOF=%s)",
                config.auth_relay_host,
                config.auth_relay_port,
                peer,
                at_eof,
            )
            return f"{tag} NO Empty challenge from relay\r\n", None, False

        if state.step == 2:
            result, at_eof = await send_recv_framed(
                state.reader,
                state.writer,
                raw_token,
                config.auth_relay_read_timeout,
            )
            if result:
                log.info("NTLM authentication succeeded for %s", peer)
                return f"{tag} OK AUTHENTICATE completed\r\n", None, True

            log.info(
                "NTLM authentication rejected for %s (EOF=%s)",
                peer,
                at_eof,
            )
            return f"{tag} NO NTLM authentication failed\r\n", None, False

        return f"{tag} BAD Unexpected authentication step\r\n", None, False

    except binascii.Error:
        return f"{tag} BAD Invalid SASL base64\r\n", None, False
    except (asyncio.TimeoutError, OSError, ValueError) as exc:
        log.warning("Auth relay error for %s: %r", peer, exc)
        return f"{tag} NO Authentication backend unavailable\r\n", None, False


async def send(writer: asyncio.StreamWriter, response: bytes) -> None:
    writer.write(response)
    await writer.drain()


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ssl_context: ssl.SSLContext,
    config: Config,
    log: logging.Logger,
) -> None:
    peer = writer.get_extra_info("peername")
    log.info("New connection from %s", peer)

    tls_active = False
    authenticated = False
    auth_state: Optional[AuthState] = None

    try:
        await send(writer, b"* OK Minimal Python IMAP server ready\r\n")

        while True:
            try:
                line = await reader.readline()
            except asyncio.LimitOverrunError:
                await send(
                    writer,
                    b"* BAD Line too long\r\n",
                )
                break

            if not line:
                log.info("Client disconnected: %s", peer)
                break

            command = line.decode("utf-8", errors="replace").strip()
            if not command:
                continue

            log.debug("RX [%s]: %s", peer, command)

            if auth_state is not None:
                if command == "*":
                    response = f"{auth_state.tag} BAD Authentication cancelled\r\n"
                    await close_relay(auth_state.writer)
                    auth_state = None
                else:
                    response, next_step, auth_ok = await handle_sasl_token(
                        command,
                        auth_state.tag,
                        auth_state,
                        peer,
                        config,
                        log,
                    )
                    if auth_ok:
                        authenticated = True
                    if next_step is not None:
                        auth_state.step = next_step
                    else:
                        await close_relay(auth_state.writer)
                        auth_state = None

                await send(writer, response.encode("ascii"))
                continue

            parts = command.split(" ", 2)
            if len(parts) < 2:
                await send(
                    writer,
                    b"* BAD Malformed command\r\n",
                )
                continue

            tag = parts[0]
            cmd = parts[1].upper()
            args = parts[2].strip() if len(parts) == 3 else ""

            if cmd == "CAPABILITY":
                capabilities = ["IMAP4rev1"]
                if not authenticated:
                    capabilities.append("AUTH=NTLM")
                if not tls_active:
                    capabilities.append("STARTTLS")
                response = (
                    f"* CAPABILITY {' '.join(capabilities)}\r\n"
                    f"{tag} OK CAPABILITY completed\r\n"
                ).encode("ascii")

            elif cmd == "STARTTLS":
                if tls_active:
                    response = f"{tag} BAD TLS already active\r\n".encode("ascii")
                else:
                    await send(
                        writer,
                        f"{tag} OK Begin TLS negotiation now\r\n".encode("ascii"),
                    )
                    log.info("Starting TLS handshake with %s", peer)
                    await writer.start_tls(ssl_context)
                    tls_active = True
                    log.info("TLS handshake completed with %s", peer)
                    continue

            elif cmd == "AUTHENTICATE":
                arg_parts = args.split(None, 1)
                mechanism = arg_parts[0].upper() if arg_parts else ""
                initial_b64 = arg_parts[1].strip() if len(arg_parts) == 2 else None

                if authenticated:
                    response = f"{tag} BAD Already authenticated\r\n".encode("ascii")
                elif not tls_active:
                    response = f"{tag} NO TLS required for authentication\r\n".encode(
                        "ascii"
                    )
                elif mechanism != "NTLM":
                    response = (
                        f"{tag} NO Unsupported authentication mechanism\r\n".encode(
                            "ascii"
                        )
                    )
                else:
                    log.info("NTLM authentication requested by %s", peer)
                    try:
                        relay_reader, relay_writer = await open_raw_relay(config)
                    except (asyncio.TimeoutError, OSError) as exc:
                        log.warning(
                            "Failed to connect to auth relay for %s: %r",
                            peer,
                            exc,
                        )
                        response = (
                            f"{tag} NO Authentication backend unavailable\r\n".encode(
                                "ascii"
                            )
                        )
                    else:
                        relay_state = AuthState(
                            tag=tag,
                            reader=relay_reader,
                            writer=relay_writer,
                        )
                        if initial_b64:
                            response_text, next_step, auth_ok = await handle_sasl_token(
                                initial_b64,
                                tag,
                                relay_state,
                                peer,
                                config,
                                log,
                            )
                            if auth_ok:
                                authenticated = True
                            if next_step is not None:
                                relay_state.step = next_step
                                auth_state = relay_state
                            else:
                                await close_relay(relay_writer)
                            response = response_text.encode("ascii")
                        else:
                            auth_state = relay_state
                            response = b"+\r\n"

            elif cmd == "LOGIN":
                response = f"{tag} NO LOGIN not configured\r\n".encode("ascii")

            elif cmd == "NOOP":
                response = f"{tag} OK NOOP completed\r\n".encode("ascii")

            elif cmd == "LOGOUT":
                await send(
                    writer,
                    f"* BYE Logging out\r\n{tag} OK LOGOUT completed\r\n".encode(
                        "ascii"
                    ),
                )
                log.info("Logout: %s", peer)
                break

            else:
                log.warning("Unsupported command: %s", cmd)
                response = f"{tag} BAD Unsupported command\r\n".encode("ascii")

            await send(writer, response)

    except (ConnectionResetError, BrokenPipeError):
        log.info("Client reset connection: %s", peer)
    except ssl.SSLError:
        log.exception("TLS error with client %s", peer)
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("Unexpected error handling client %s", peer)
    finally:
        if auth_state is not None:
            await close_relay(auth_state.writer)
        if not writer.is_closing():
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass
        log.info("Closing connection: %s", peer)


def build_ssl_context(config: Config) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        certfile=config.cert_file,
        keyfile=config.key_file,
    )
    return context


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Minimal TLS IMAP NTLM relay")
    parser.add_argument("--host", default=os.getenv("IMAP_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("IMAP_PORT", "143")))
    parser.add_argument(
        "--relay-host",
        default=os.getenv("AUTH_RELAY_HOST", "127.0.0.1"),
    )
    parser.add_argument(
        "--relay-port",
        type=int,
        default=int(os.getenv("AUTH_RELAY_PORT", "6666")),
    )
    parser.add_argument(
        "--cert",
        default=os.getenv("TLS_CERT_FILE", "server.crt"),
    )
    parser.add_argument(
        "--key",
        default=os.getenv("TLS_KEY_FILE", "server.key"),
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=env_float("AUTH_RELAY_CONNECT_TIMEOUT", 10.0),
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=env_float("AUTH_RELAY_READ_TIMEOUT", 2.0),
    )
    parser.add_argument(
        "--log-level",
        default=os.getenv("LOG_LEVEL", "INFO").upper(),
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
    )
    return parser.parse_args()


async def main(config: Config) -> None:
    ssl_context = build_ssl_context(config)
    log = logging.getLogger("imap")
    log.info(
        "Starting IMAP server on %s:%d (raw NTLM relay -> %s:%d)",
        config.host,
        config.port,
        config.auth_relay_host,
        config.auth_relay_port,
    )

    async def client_connected(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        await handle_client(reader, writer, ssl_context, config, log)

    server = await asyncio.start_server(
        client_connected,
        config.host,
        config.port,
        limit=1024 * 1024,
        start_serving=True,
    )
    log.info("Server ready")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    args = parse_args()
    config = Config(
        host=args.host,
        port=args.port,
        auth_relay_host=args.relay_host,
        auth_relay_port=args.relay_port,
        auth_relay_connect_timeout=args.connect_timeout,
        auth_relay_read_timeout=args.read_timeout,
        cert_file=args.cert,
        key_file=args.key,
        log_level=args.log_level,
    )
    logging.basicConfig(
        level=getattr(logging, config.log_level),
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    try:
        asyncio.run(main(config))
    except KeyboardInterrupt:
        logging.getLogger("imap").info("Server stopped")
