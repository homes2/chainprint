# chainprint

A small Go utility for inspecting the certificate chain a TLS endpoint actually
serves. It dials the target, keeps every certificate from the handshake, and
prints one row per link with its expiry date so short-lived leaf certificates
stand out before they break an RPC client.

Built for checking internal gRPC/RPC endpoints where the leaf rotates weekly
but the intermediate sits untouched for a year.

## What it does

- Resolves `host:port`, or assumes port 443 when the port is omitted.
- Uses `crypto/tls` with SNI set from the host part and a TLS 1.2 floor.
- Walks `PeerCertificates` in the order the server sent them (leaf first).
- Prints position, subject, expiry date, days remaining and a status column.
- Marks links `soon` inside the `-warn` window (default 30 days) and `expired`
  once the not-after time has passed.
- Reads targets from stdin when no arguments are given, one per line; blank
  lines and `#` comments are skipped.

## Usage

```
go run . rpc.internal:443
go run . -warn 14 -timeout 5s rpc-a.internal:443 rpc-b.internal:443
printf 'rpc.internal:443\n' | go run .
```

Sample output:

```
rpc.internal:443 (2 links)
  #  SUBJECT                  EXPIRES     DAYS  STATUS
  1  CN=rpc.internal          2025-06-14  12    soon
  2  CN=Internal Issuing CA   2031-02-01  2078  ok
renewal window: earliest link expires in 12 days
```

## Caveats

- Verification is skipped on purpose: the tool reports what is served, not
  whether the chain validates against the local trust store.
- Only the first chain the server offers is inspected; there is no
  renegotiation and no OCSP or CRL lookup.
- A failed target prints an `error` row and the process exits 1 after the
  remaining targets are processed.
- Handshakes are capped by `-timeout`; slow endpoints are reported, not
  retried.

## Tests

```
go test ./...
```
