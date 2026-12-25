---
system: cl-stack-ssl
test-system: cl-stack-ssl/tests
brief: docs/ssl-stream-io.md
---

# cl-stack-ssl#69: raw SSL I/O on any cl+ssl stream

Implement `call-with-ssl-stream-io` and `with-ssl-stream-io` as the brief
(`docs/ssl-stream-io.md`) says, in `src/ssl-io.lisp`, exported from
`src/package.lisp`, with the cl+ssl internals added to `*cl+ssl-internals*`.
Update the README (SSL I/O surface table, ABCL paragraph) and bump the patch
version in `cl-stack-ssl.asd`.

The four sealed tests in `tests/ssl-io-test.lisp` fail now (undefined
function). All other tests stay green. The verdict runs on SBCL and on ABCL
(`CL_REPOSITORY_LISP=abcl-bin`); ABCL is where the Lisp BIO is used.
