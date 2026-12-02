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
  value. Its first flight is a chaos plan drawn per connection from ranges read off the captured Initials (2 packets of
  1250 B, 3–12 CRYPTO pieces, 2–10 PINGs and 1–7 PADDING runs per packet): the chaos ranges, the packet count (2), the first packet number (1; quic-go patch 9's `InitialPacketNumber`) and the GREASE transport parameter's length (0–15 bytes) were then compiled by `cuven-fpc` from 60 captured first flights (`core/testdata/personas`). Record sizing is measured: uploading 400 kB over HTTP/2, Chromium 158
  wrote full 16 KiB records (16401 bytes with header and tag) from the first bulk record on, so the persona turns
  Go's ramp off. The HTTP/2 first flight and carrier timing are not captured and keep today's values.
  Experimental: the built-in is unchanged.
