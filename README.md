# IMAP NTLM Relay

`imap_relay.py` is a minimal TLS-enabled IMAP server that relays NTLM authentication to a local backend. It is intended for controlled authentication-testing environments and does not implement a general-purpose IMAP mailbox service.

## Features

- Listens on TCP port 143 by default.
- Requires TLS before authentication.
- Advertises `AUTH=NTLM` and `STARTTLS` capabilities.
- Supports the NTLM SASL Type 1 and Type 3 exchange.
- Forwards NTLM tokens to a raw relay backend over a framed TCP connection.
- Supports `CAPABILITY`, `STARTTLS`, `AUTHENTICATE`, `NOOP`, and `LOGOUT`.
- Rejects `LOGIN` and unsupported IMAP commands.
- Includes backend connection and response timeouts.

## Requirements

- Python 3.10 or newer
- A TLS certificate and private key
- A local NTLM relay backend listening on the configured relay port
- Root privileges or a suitable port capability when listening on port 143

## Security Notice

Only run this server on systems and accounts you are authorized to test. Do not expose the relay or its backend to untrusted networks. Ensure that generated certificates and private keys are handled securely and never committed to source control.

## Setup

Generate a local self-signed certificate for testing:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout server.key -out server.crt -days 365
```

Start the relay:

```bash
sudo python3 imap_relay.py \
  --host 0.0.0.0 \
  --port 143 \
  --relay-host 127.0.0.1 \
  --relay-port 6666 \
  --cert server.crt \
  --key server.key
```

The server will accept IMAP connections but will not permit authentication until the client completes TLS negotiation.

## Configuration

Command-line options take precedence over environment variables.

| Option | Environment variable | Default | Description |
|---|---|---:|---|
| `--host` | `IMAP_HOST` | `0.0.0.0` | IMAP listen address |
| `--port` | `IMAP_PORT` | `143` | IMAP listen port |
| `--relay-host` | `AUTH_RELAY_HOST` | `127.0.0.1` | NTLM relay backend address |
| `--relay-port` | `AUTH_RELAY_PORT` | `6666` | NTLM relay backend port |
| `--cert` | `TLS_CERT_FILE` | `server.crt` | TLS certificate file |
| `--key` | `TLS_KEY_FILE` | `server.key` | TLS private key file |
| `--connect-timeout` | `AUTH_RELAY_CONNECT_TIMEOUT` | `10.0` | Backend connection timeout in seconds |
| `--read-timeout` | `AUTH_RELAY_READ_TIMEOUT` | `2.0` | Backend response timeout in seconds |
| `--log-level` | `LOG_LEVEL` | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` |

Example using environment variables:

```bash
export IMAP_PORT=1143
export AUTH_RELAY_HOST=127.0.0.1
export AUTH_RELAY_PORT=6666
export TLS_CERT_FILE=server.crt
export TLS_KEY_FILE=server.key
export LOG_LEVEL=INFO

python3 imap_relay.py
```

## Authentication Flow

1. The IMAP client connects and negotiates TLS with `STARTTLS`.
2. The client sends an `AUTHENTICATE NTLM` command.
3. The server opens a connection to the local relay backend.
4. The client's NTLM Type 1 token is sent to the backend as a binary frame.
5. The backend's NTLM Type 2 challenge is returned to the client.
6. The client's NTLM Type 3 token is sent to the backend.
7. The server reports success or rejection over IMAP.

Backend frames use a 2-byte length header followed by the binary payload. Payloads and relay responses are limited to 32,767 bytes.

## Running a Test Session

The relay backend must already be running on the configured host and port. For example, with an Impacket SOCKS backend available:

```bash
sudo ntlmrelayx.py \
  -t <protocol>://<target-ip> \
  --smb2support \
  -socks \
  -socks-address 127.0.0.1 \
  -socks-port 1080
```

Then start `imap_relay.py` as described above and connect to it with an NTLM-capable IMAP client.

## Testing

Run the included unit tests:

```bash
python3 -m unittest test_imap_relay.py
```

The tests cover relay frame handling, oversized NTLM tokens, and invalid SASL base64 input.

## Supported Commands

| Command | Behavior |
|---|---|
| `CAPABILITY` | Lists IMAP4rev1, `AUTH=NTLM`, and `STARTTLS` as applicable |
| `STARTTLS` | Starts the TLS upgrade |
| `AUTHENTICATE NTLM` | Starts the two-step NTLM authentication exchange |
| `NOOP` | Returns a successful no-operation response |
| `LOGOUT` | Returns a logout response and closes the connection |
