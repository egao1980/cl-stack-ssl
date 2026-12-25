# Raw SSL I/O on any cl+ssl stream (#69)

Brief for the team-solve run of egao1980/cl-stack-ssl#69. Section of the SSL
I/O surface (README "SSL I/O surface").

## Problem

`ssl-read` / `ssl-write` / `ssl-shutdown` on `(ssl-stream-handle tls)` work on
a descriptor BIO (SBCL, CCL, ECL). On ABCL cl+ssl uses a Lisp BIO (#65): its
callbacks read and write the socket stream that cl+ssl binds only inside its
own stream methods. Called from outside, the callbacks see no stream and
`SSL_read` fails (`SSL_get_error` 1). Dependents that drive the SSL* themselves
(io-protocol `socket/tls.lisp`, http-backend-async `src/tls.lisp`) break on
ABCL.

## API

```lisp
(cl-stack-ssl:call-with-ssl-stream-io stream function &key (blocking t))
;; → the values of FUNCTION, called with one argument: (ssl-stream-handle stream)

(cl-stack-ssl:with-ssl-stream-io (ssl stream &key (blocking t))
  body...)
;; = (call-with-ssl-stream-io stream (lambda (ssl) body...) :blocking blocking)
```

- For the dynamic extent of FUNCTION every SSL call on that SSL* works on the
  BIO cl+ssl chose for STREAM: on a Lisp BIO the socket stream is bound for the
  callbacks; on a descriptor BIO nothing is bound.
- `BLOCKING` (default T) applies to a Lisp BIO: NIL makes a read with no input
  available return at once (`SSL_get_error` → `:want-read`), as cl+ssl's
  non-blocking stream reads do (`*bio-blockp*`). A descriptor BIO keeps its
  descriptor's mode.
- STREAM not made by cl+ssl (`cl+ssl:make-ssl-client-stream` /
  `make-ssl-server-stream`): `type-error` (datum STREAM), signalled before
  FUNCTION runs.
- Both symbols exported from `cl-stack-ssl`, with docstrings.

## Locked decisions

- Names, lambda lists and return values as above. No other new export.
- cl+ssl internals it needs (the BIO socket variable, the blocking flag, the
  stream's socket accessor, the stream class) go through `*cl+ssl-internals*`
  (`src/internals.lisp`, #59), so `check-ssl-io-surface` names a missing one at
  load. No `cl+ssl::` in `src/` (test `src-names-no-cl+ssl-internal`).
- No lock: as for the rest of the surface, one thread at a time per SSL object.
- No change to `ssl-read` / `ssl-write` signatures.
- README: a row in the SSL I/O surface table and the ABCL paragraph says to
  wrap raw calls on a cl+ssl stream in `with-ssl-stream-io`.
- `ssl-io-on-a-loopback-connection` keeps its ABCL skip (it shows the raw
  calls without the wrapper); `ssl-stream-io-on-a-loopback-connection` covers
  ABCL.

## Tests (sealed)

`tests/ssl-io-test.lisp`: `ssl-stream-io-on-a-loopback-connection`,
`ssl-stream-io-without-blocking`, `with-ssl-stream-io-binds-the-ssl`,
`ssl-stream-io-wants-a-cl+ssl-stream`. Verdict on ABCL:
`CL_REPOSITORY_LISP=abcl-bin bash "$CHECK"`; also SBCL (default).

## Follow-ups (not in this run)

- io-protocol `socket/tls.lisp` and http-backend-async `src/tls.lisp` wrap
  their raw SSL calls in `with-ssl-stream-io` (issues filed after release).
