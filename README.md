imap_relay.py implements an asynchronous, minimal IMAP server that requires TLS and relays NTLM authentication to a local backend.

Key details:

    Listens on 0.0.0.0:143 using an SSL/TLS server.
    Advertises AUTH=NTLM and STARTTLS capabilities.
    Performs STARTTLS upgrades and rejects plaintext authentication.
    Supports a two-step NTLM SASL exchange:
        Sends the client’s NTLM Type 1 token to a raw relay at 127.0.0.1:6666.
        Relays the Type 3 token and reports success or rejection.
    Uses a simple length-prefixed binary protocol (2-byte length + payload) with backend connection/read timeouts.
    Supports basic IMAP commands: CAPABILITY, STARTTLS, AUTHENTICATE, NOOP, and LOGOUT.
    Rejects LOGIN and unsupported commands.
    Includes detailed debug logging and handles disconnects, TLS errors, cancellation, and backend failures.


