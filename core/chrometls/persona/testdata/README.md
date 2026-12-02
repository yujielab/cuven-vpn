# Persona test data

- `chromium-158-tcp-hellos.hex`, `chromium-158-quic-hello.hex`: ClientHello handshake messages that the container's
  **Chromium 158** (Chrome for Testing, headless, a fresh profile; not branded Chrome) sent to a loopback listener for
  `https://relay.test/` (TCP), and inside its first QUIC Initials (decrypted with the RFC 9001 Initial keys, CRYPTO
  data reassembled). DESIGN14 P0's capture rules: loopback only, a reserved `.test` name, no resumption, no user traffic.
  The random, the session ID and the key shares are the browser's random values for those connections; nothing else
  varies between hellos except GREASE values and the extension order.
- `chromium-158-loopback.json`: a persona compiled from them. TCP and QUIC hellos match extension for extension; the
  QUIC transport parameters match Chromium's set and values except two residuals: the client source connection ID
  is 8 bytes (Chromium's is empty; needs WP-HOP's demultiplexing) and max_idle_timeout stays Cuven's dead-path
  value. Its first flight is a chaos plan drawn per connection from ranges read off the captured Initials (2–3 packets of
  1250 B, 3–10 CRYPTO pieces, 1–6 PINGs and 1–4 PADDING runs per packet); the ranges come from a handful of
  connections, not a measured distribution. Record sizing, the HTTP/2 first
  flight and carrier timing are not matched yet and keep today's values. Experimental: the built-in is unchanged.
