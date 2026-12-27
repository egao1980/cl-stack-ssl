# cl-stack-ssl

MIT. Ships **OpenSSL** shared libraries (`libssl` + `libcrypto`, same build) as
[cl-repository](https://github.com/egao1980/cl-repository) platform overlays, and
depends on stock [cl+ssl](https://github.com/cl-plus-ssl/cl-plus-ssl) for the Lisp API.

**Not** a fork of cl+ssl. Discovery/install is the product; the API stays upstream.

| | |
|--|--|
| ASDF | `cl-stack-ssl` |
| GHCR | `ghcr.io/egao1980/cl-systems/cl-stack-ssl:<openssl-ver>` |
| Tracks | [egao1980/cl-stack#12](https://github.com/egao1980/cl-stack/issues/12) |

## Consumer

```lisp
;; After `cl-repo sync` / `cl-repo install cl-stack-ssl` (overlay lands in native/):
(asdf:load-system "cl-stack-ssl")   ; pulls stock cl+ssl — no extra ensure call
;; then use cl+ssl as usual
```

Optional diagnostic: `(cl-stack-ssl:ensure-ssl)` → `(values t "3.5.9")`.

Use `(cl-stack-ssl:openssl-library :crypto)` or
`(cl-stack-ssl:openssl-library :ssl)` for the loaded CFFI library name.
Pass it as the `:library` argument to `cffi:foreign-symbol-pointer`.
`(cl-stack-ssl:openssl-library-pathname :ssl)` returns the path CFFI
currently records, including after a bundle has reopened its libraries.
Both functions accept `:ssl` and `:crypto` and signal an error if the
selected library is unavailable.

Loading the system first points cl+ssl at the overlay's `libssl` / `libcrypto` (system `cl-stack-ssl/paths`, loaded before cl+ssl), so a distro or Homebrew OpenSSL never wins. This matters on macOS, where Homebrew's `openssl` is now OpenSSL 4, which removed functions cl+ssl calls (`ASN1_STRING_data`). Set `CL_STACK_SSL_SYSTEM_OPENSSL=1` to use the system library instead. If cl+ssl was loaded before cl-stack-ssl, its choice stands and a warning says so.

Package versions are `<openssl>[.<packaging revision>]`: 3.5.9.1 ships OpenSSL 3.5.9.

Loading the system installs the **OS trust store** on cl+ssl's global
`SSL_CTX` (overlay OpenSSL has no compiled-in `OPENSSLDIR` on the
consumer machine). `SSL_CERT_FILE` / `SSL_CERT_DIR` win when set.
When they are unset, the path OpenSSL accepted is exported as
`SSL_CERT_FILE` / `SSL_CERT_DIR` for later `:default` contexts and child
processes. Since 3.5.9.7 a location OpenSSL rejects is never exported (#32).

On macOS and Windows the OS store is exported to a PEM bundle in
`$XDG_CACHE_HOME/cl-stack-ssl/` (`~/.cache/cl-stack-ssl/`), named by its
SHA-256. Every process with the same store reuses that file; a new one appears
only when the store changes. Before 3.5.9.8 each process left a
`cl-stack-ssl-certs-*.pem` in `TMPDIR` (#34). Those are safe to delete:
`find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'cl-stack-ssl-certs-*.pem' -mmin +60 -delete`.

| Platform | Source |
|----------|--------|
| Linux / Unix | `ca-certificates.crt` / hashed `/etc/ssl/certs` (and siblings) |
| macOS | Keychain anchors + certificates the user/admin trust settings make TLS roots (PEM fallback) |
| Windows | CryptoAPI `ROOT` + OpenSSL 3.2+ `org.openssl.winstore:` |

```lisp
(cl-stack-ssl:discover-system-cert-store)
;; => ((:SOURCE :KEYCHAIN :PATH "…" :COUNT 150) …)

(cl-stack-ssl:ensure-system-cert-store) ; also run from ASDF load / ENSURE-SSL
(cl-stack-ssl:ssl-ctx-use-system-cert-store ctx) ; extra SSL_CTX
```

macOS trust settings (3.5.9.19, #58): each certificate is read with
`SecTrustSettingsCopyTrustSettings` in the user, admin and system domains, in
that order; the first domain with an entry for TLS decides. Only TrustRoot /
TrustAsRoot (for every policy or the SSL policy, not limited to one host or
app) puts it in the bundle. A root marked "Never Trust" (or Unspecified) is left
out, also a system anchor; a certificate trusted for S/MIME only is left out.
Before, every certificate with trust settings went in, whatever they said.

Rules as policies (3.5.9.25, #81, #84): the trust-settings precedence and the
checks each verify mode runs are written as `policy-protocol` policies in
`rules/` (system `cl-stack-ssl/rules`) and shipped as the plain CL that
`policy-to-lisp` makes of them (`src/trust-rules.lisp`,
`src/verify-rules.lisp`). cl-stack-ssl does not load the logic stack. After
changing a policy run `(cl-stack-ssl/rules:write-generated-rules)` and commit
both; a test fails while a generated file is out of date.

Skip the load-time hook: `CL_STACK_SSL_NO_SYSTEM_CERTS=1` or
`(setf cl-stack-ssl:*auto-system-cert-store* nil)` before load.

**Saved images** (`uiop:dump-image`, `save-lisp-and-die`) need nothing extra
since 3.5.9.4. Before the image is saved, `forget-ssl-state` drops cl+ssl's
global `SSL_CTX`, `SSL_METHOD` and BIO method, and the trust-store state. These
are pointers and files of the building process. When the image starts,
`restore-ssl-state` initializes a new context and installs the trust store
again. Earlier versions saved the old context, and the first handshake in a
built executable faulted inside libssl (#23).

**`cl+ssl:reload`** is safe since 3.5.9.13 (#38). `cl-stack-ssl/paths` opens the
overlay's libcrypto and libssl by absolute path and tells cl+ssl they are
loaded (`:cl+ssl-foreign-libs-already-loaded`), so a reload never closes and
reopens them. Before, a reload on macOS reopened libssl after the system
LibreSSL that Security.framework loads, SBCL re-linked cl+ssl's functions to
LibreSSL, and `SSL_CTX_new` faulted. A reload drops cl+ssl's global context:
call `(cl-stack-ssl:restore-ssl-state)` after it to get the trust store and
TLS defaults back.

**ABCL (since 3.5.9.21, #65).** On ABCL CFFI's `:DEFAULT` resolves a symbol
from the JVM process before the libraries CFFI loaded, and macOS Java has
already loaded the system LibreSSL (`libcrypto.46`), which answers to the same
names as OpenSSL 3. `cl-stack-ssl/paths` therefore leaves
`:cl+ssl-foreign-libs-already-loaded` off until cl+ssl is loaded there, so
cl+ssl binds its crypto functions to the overlay's `libcrypto` record, and
cl-stack-ssl's own calls pass the overlay library explicitly
(`src/internals.lisp`). `cl+ssl:stream-fd` on ABCL returns the Lisp stream
instead of reflecting into Java sockets (JDK 17+ hides the descriptor): cl+ssl
uses a Lisp BIO, whose callbacks need the socket that cl+ssl binds only
inside its own stream methods. Since 3.5.9.28 wrap raw `ssl-read` /
`ssl-write` / `ssl-shutdown` calls on a cl+ssl stream in `with-ssl-stream-io`
(#69); it binds nothing on a descriptor BIO, so the same code runs on every
Lisp. Staging `SSL_CERT_FILE` / `SSL_CERT_DIR` goes through libc because

Since 3.5.9.31 `ssl-read` / `ssl-write` / `bio-read` / `bio-write` copy their
range with one memory copy (64 KiB: 9 ms → 0.02 ms, #97); cl+ssl's own Lisp BIO
still moves octets one at a time.

**Miser (since 3.5.9.32, #66, #100).** cl+ssl uses its Lisp BIO there too, so
raw calls on a cl+ssl stream need `with-ssl-stream-io` as on ABCL; a
descriptor for `ssl-set-fd` comes from `miser-socket:with-socket-descriptor`.
Miser closes every foreign library of a saved executable: cl-stack-ssl opens
its own again at start, the overlay's first. Other libraries are the
program's to open (`cffi:reload-foreign-libraries`).

`(setf uiop:getenv)` is not implemented on ABCL. A cl+ssl fasl compiled by an
older cl-stack-ssl is detected at load and recompiled from source. Since
3.5.9.24 a cl+ssl loaded before cl-stack-ssl (dexador does that) is moved to
the overlay with `cl+ssl:reload`; it had opened the JVM's system LibreSSL on
macOS (#74). Elsewhere a late load still warns and keeps cl+ssl's libraries.

CCL saved images on macOS work since 3.5.9.13. CCL reopens a saved image's
libraries newest first, so Security.framework (and its LibreSSL) came back
before the overlay and OpenSSL calls went to LibreSSL. A dump hook now reopens
the overlay's libraries just before the save, which makes them the newest.
Since 3.5.9.18 a second dump hook puts whatever libssl / libcrypto cl+ssl
opened (the overlay, or a system OpenSSL in a checkout with no `lib/`) first
in CCL's list, without closing them (#50).

Since 3.5.9.11 an image whose libssl / libcrypto are closed at start (a program
that closes its foreign libraries before the dump and never uses TLS) starts
fine: `restore-ssl-state` skips the trust store and TLS defaults, and
`ensure-ssl` installs the store once the libraries are open again (#25).

Clean container: Roswell/SBCL, **no** `libssl-dev` — install from GHCR, then load.
A distro `libssl` in the image does not matter: `cl-stack-ssl/paths` hands cl+ssl
the overlay's files by absolute path (`native/`, else `lib/<os>-<arch>/` in a
checkout). No `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH`.

Smoke (linux/amd64): `scripts/smoke-clean-container.sh [version]` (Docker). It installs the package with cl-repo in the ci-base image, which has the distro `libssl3`, and checks that the overlay OpenSSL is bound and a verified TLS request works.

## SSL I/O surface

Since 3.5.9.5 the system exports the few OpenSSL calls a caller needs to drive
the SSL object of a cl+ssl stream itself, for example to hold its own lock
around every SSL call and wait for the descriptor outside it (io-socket/tls).
The foreign functions are defined here, so callers use no cl+ssl internals.

```lisp
(let ((tls (cl+ssl:make-ssl-client-stream fd :hostname "example.org")))
  (cl-stack-ssl:with-ssl-stream-io (ssl tls)        ; the SSL*, on every Lisp
    (cl-stack-ssl:ssl-set-mode ssl (logior cl-stack-ssl:+ssl-mode-enable-partial-write+
                                           cl-stack-ssl:+ssl-mode-accept-moving-write-buffer+))
    (let ((ret (cl-stack-ssl:ssl-write ssl octets :start 0 :end n)))
      (unless (plusp ret)
        (case (cl-stack-ssl:ssl-error-name (cl-stack-ssl:ssl-get-error ssl ret))
          ((:want-read :want-write) …)                ; wait for the fd, retry
          (t (cl-stack-ssl:signal-ssl-io-error ssl ret :operation "SSL_write")))))))
```

| Function | OpenSSL |
|--|--|
| `ssl-stream-handle` / `(setf ssl-stream-handle)` | the SSL* of a cl+ssl stream; set it to NIL to take the object over (then `ssl-free` is yours) |
| `with-ssl-stream-io` / `call-with-ssl-stream-io` (3.5.9.28) `:blocking` | none: makes raw calls on a cl+ssl stream work on cl+ssl's Lisp BIO (ABCL); `:blocking nil` there makes a read with no input answer `:want-read` |
| `ssl-read`, `ssl-write` (octet vector, `:start` `:end`) | `SSL_read`, `SSL_write` (error queue cleared first) |
| `ssl-get-error`, `ssl-error-name` | `SSL_get_error`, code → `:want-read` … |
| `ssl-pending`, `ssl-set-mode`, `ssl-shutdown`, `ssl-free` | `SSL_pending`, `SSL_set_mode`, `SSL_shutdown`, `SSL_free` |
| `ssl-error-queue`, `signal-ssl-io-error` → `ssl-io-error` | drain `ERR_get_error` |
| `ssl-peer-certificate` (3.5.9.10) → DER octets or NIL, verified-p | `SSL_get1_peer_certificate`, `i2d_X509`, `SSL_get_verify_result` |
| `cl+ssl-error` (3.5.9.16), a type | every cl+ssl condition, exported or not: catch a failed handshake with no `cl+ssl::` symbol |

None of them locks: OpenSSL allows one thread at a time in an SSL object.
`ssl-stream-handle` reads cl+ssl's `ssl-stream-handle` slot accessor (cl+ssl
exports no accessor for it). Every cl+ssl internal this system uses (that
accessor, the global context variables a saved image drops, the two condition
types of `cl+ssl-error`) is in one list and looked up by name (3.5.9.19, #59).
Loading the system runs `check-ssl-io-surface`, which fails with a message naming
anything missing: one of those internals or one of the OpenSSL functions.

## Client handshake surface (3.5.9.15)

A caller that makes and drives its own client SSL*, with no cl+ssl stream:
on a socket descriptor, or on two memory BIOs whose ciphertext it carries
itself (TLS inside an https proxy tunnel). Read and write with `ssl-read` /
`ssl-write` above.

```lisp
(let ((ssl (cl-stack-ssl:ssl-new (cl-stack-ssl:current-global-context))))
  (cl-stack-ssl:ssl-set-fd ssl fd)                  ; or ssl-set-bio + make-memory-bio
  (cl-stack-ssl:ssl-set-hostname ssl "example.org")  ; SNI
  (cl-stack-ssl:ssl-set-alpn-protocols ssl '("h2" "http/1.1"))
  (cl-stack-ssl:ssl-set-connect-state ssl)
  (loop for ret = (cl-stack-ssl:ssl-connect ssl)
        until (= ret 1)
        do (case (cl-stack-ssl:ssl-error-name (cl-stack-ssl:ssl-get-error ssl ret))
             ((:want-read :want-write) …)            ; wait for the fd
             (t (cl-stack-ssl:signal-ssl-io-error ssl ret :operation "SSL_connect"))))
  (cl-stack-ssl:ssl-verify-peer ssl "example.org")   ; or ssl-verify-error
  (cl-stack-ssl:ssl-selected-alpn-protocol ssl))     ; → "h2" or NIL
```

| Function | OpenSSL |
|--|--|
| `ssl-new` (context), `ssl-set-connect-state`, `ssl-connect` | `SSL_new`, `SSL_set_connect_state`, `SSL_connect` (error queue cleared first) |
| `ssl-set-fd`, `ssl-set-bio` | `SSL_set_fd`, `SSL_set_bio` (the SSL* owns the BIOs) |
| `make-memory-bio`, `bio-read`, `bio-write`, `bio-pending`, `bio-free` | `BIO_new(BIO_s_mem)`, `BIO_read`, `BIO_write`, `BIO_ctrl_pending`, `BIO_free` (BIO calls keep the error queue, 3.5.9.17) |
| `ssl-set-hostname`, `ssl-set-alpn-protocols`, `ssl-selected-alpn-protocol` | SNI, `SSL_set_alpn_protos`, `SSL_get0_alpn_selected` |
| `ssl-verify-result`, `verify-error-string` | `SSL_get_verify_result`, `X509_verify_cert_error_string` |
| `ssl-verify-peer` (ssl hostname `:mode`) → T or `ssl-verify-error` (`-hostname`, `-code`, `-reason`) | cl+ssl's client check: certificate present (`:required`, `:chain`), host name skipped under `:chain` (3.5.9.20), verify result, host name by OpenSSL's `X509_check_host` (RFC 6125) or, for an IP address, `X509_check_ip_asc` (3.5.9.19; before: `cl+ssl:verify-hostname`) |
| `certificate-names-host-p` (der host) → true or NIL; `ssl-verify-error` when DER is not one certificate | the same host name / IP check on DER octets, for a caller with no SSL* (a `:tls-peer-check`): `d2i_X509`, `X509_check_host` or `X509_check_ip_asc`, `X509_free`. Names only, no chain or dates (3.5.9.23) |

On memory BIOs, flush the write BIO after each `ssl-connect` (a failed
handshake leaves an alert there), then ask `ssl-get-error`: `bio-read` and
`bio-write` leave the error queue alone, so `signal-ssl-io-error` still gets
the reason (`wrong version number` from a non-TLS peer).

## Client streams for wire clients (3.5.9.19)

A database, cache, broker or mail client wraps its socket with one call. No
cl+ssl symbol needed, and the server is checked unless the caller says not to.

```lisp
(handler-case
    (cl-stack-ssl:make-tls-client-stream fd-or-socket-stream
                                         :hostname "db.example.org"
                                         :ca-file "/etc/db/ca.pem") ; optional
  (cl-stack-ssl:ssl-verify-error (e)       ; chain or host name refused
    (cl-stack-ssl:tls-error-reason e))
  (cl-stack-ssl:tls-error (e)              ; any other TLS failure
    (cl-stack-ssl:tls-error-cause e)))     ; cl+ssl's condition, or NIL
```

| Argument | |
|--|--|
| socket | a descriptor (stays yours to close) or a socket stream (closed with the TLS stream) |
| `:hostname` | SNI and the name checked; an IP address literal is checked against the certificate's IP entries and sent as no SNI |
| `:verify` | `:required` (default): a certificate that chains to a trusted CA and names the host; `:optional`: checked when sent; `:chain` (3.5.9.20): a certificate that chains to a trusted CA, host name not checked; `nil`: nothing (the only way to skip it). With `:required` or `:optional`, a missing `:hostname` is an error before any I/O; `:chain` needs none (one given still goes out as SNI) |
| `:ca-file` | trust only this PEM file, on a new context with the same TLS defaults |
| `:context` | an `SSL_CTX` of yours (`cl+ssl:make-context`, client certificates), used as given |

**Chain only (`:verify :chain`, 3.5.9.20).** Like libmysqlclient `VERIFY_CA`
or libpq `sslmode=verify-ca`. It trusts *every* certificate the trusted CAs
issued, for any host. Use it with a private CA that signs only the one service
you talk to, whose certificate names no host (MySQL's auto-generated server
certificate and its `ca.pem`):

```lisp
(cl-stack-ssl:make-tls-client-stream fd :verify :chain :ca-file "/var/lib/mysql/ca.pem")
```

Never with the OS trust store: any server holding any public certificate would
pass. There, keep `:required`.

Returns a binary cl+ssl stream. Conditions: `tls-error` (readers
`tls-error-hostname`, `tls-error-reason`, `tls-error-cause`) is the base;
`ssl-verify-error` (certificate refused) and `tls-handshake-error` (non-TLS
peer, no common version or suite, reset) are its kinds; `ssl-io-error` is one
too. Socket conditions (timeouts, resets from io-socket) pass through. Reads and
writes on the stream signal cl+ssl's own conditions: catch
`(or cl-stack-ssl:tls-error cl-stack-ssl:cl+ssl-error)` for both.

## Calling OpenSSL encoders over CFFI

`OSSL_ENCODER_CTX_new_for_pkey` keeps its output type and structure strings
by pointer. Pass foreign strings that live as long as the context
(`cffi:with-foreign-strings` around the whole use), not `:string` arguments,
which CFFI frees when the call returns: the context then matches nothing and
`OSSL_ENCODER_to_bio` fails with an empty error queue (#36). The PKCS#8
structure is named `"PrivateKeyInfo"`. `tests/encoder-test.lisp` shows it.

## TLS defaults (3.5.9.9)

Loading the system sets these on cl+ssl's global SSL_CTX (reasons and
sources: cl-stack [crypto.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/crypto.md#algorithm-defaults-2026-12)):

| Setting | Value |
|--|--|
| Minimum version | TLS 1.2 |
| TLS 1.2 suites | `ECDHE+AESGCM:ECDHE+CHACHA20` (no RSA key exchange, no CBC) |
| TLS 1.3 suites | OpenSSL 3.5 default (AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM) |
| Key-share groups | OpenSSL 3.5 default, hybrid post-quantum first: `X25519MLKEM768`, then `X25519` / `secp256r1`, … |

A loopback handshake between two stack peers negotiates TLS 1.3 with
`X25519MLKEM768`. Opt out with `(setf cl-stack-ssl:*tls-defaults* nil)`
before loading or `CL_STACK_SSL_NO_TLS_DEFAULTS=1`. Contexts of your own:

```lisp
(let ((ctx (cl+ssl:make-context)))
  (cl-stack-ssl:apply-tls-defaults :context ctx)                       ; same defaults
  (cl-stack-ssl:apply-tls-defaults :context ctx :groups "X25519MLKEM768:X25519")
  …)
```

A server's context (3.5.9.30), with the same defaults and, when it asks for client
certificates, a session id context, so a client can resume its session:

```lisp
(cl-stack-ssl:make-tls-server-context :certificate "server.crt" :key "server.key"
                                      :client-ca "clients.crt"      ; optional
                                      :client-verify :optional)     ; default :required with a CA
;; → SSL_CTX; free it with cl+ssl:ssl-ctx-free. A bad or missing file: TLS-ERROR.
```

What a connection got (`ssl` from `ssl-stream-handle`):

```lisp
(cl-stack-ssl:ssl-version-name ssl)  ; "TLSv1.3"
(cl-stack-ssl:ssl-group-name ssl)    ; "X25519MLKEM768"
(cl-stack-ssl:ssl-cipher-name ssl)   ; "TLS_AES_256_GCM_SHA384"
```

Also: `ssl-ctx-min-proto-version`, `ssl-ctx-set-max-proto-version`,
`ssl-ctx-cipher-names`; a rejected value signals `tls-defaults-error`.

`(cl-stack-ssl:current-global-context)` (3.5.9.14) is the `SSL_CTX` cl+ssl uses
in this thread: the one `cl+ssl:with-global-context` binds, else the process
default. To run TLS on another thread with the caller's context, pass it over
and bind it there with `with-global-context`.

## Build natives locally

```bash
./scripts/build-openssl.sh          # OPENSSL_VERSION=3.5.9 by default
TARGET_ARCH=amd64 ./scripts/build-openssl.sh   # macOS: x86_64 build on an arm64 Mac
# → lib/<os>-<arch>/libssl.* libcrypto.* (+ versioned sonames / Windows DLLs)
```

## Publish

Tag `v<openssl-ver>` or `workflow_dispatch` → `.github/workflows/publish-oci.yml`

| Platform | Runner |
|----------|--------|
| `linux/amd64` | `ubuntu-latest` |
| `linux/arm64` | `ubuntu-24.04-arm` |
| `darwin/arm64` | `macos-latest` |
| `darwin/amd64` | `macos-latest`, cross build (`TARGET_ARCH=amd64`): Intel Macs, Rosetta Lisps (3.5.9.12) |
| `windows/amd64` | `windows-latest` |

Windows build: `scripts/build-openssl.ps1` (VS Build Tools + Strawberry Perl via `winget` in CI).

Policy: [cl-stack overlays](https://github.com/egao1980/cl-stack/blob/main/docs/overlays.md),
[overlay CI](https://github.com/egao1980/cl-stack/blob/main/docs/overlay-ci.md).

## License

- This repo: MIT (`LICENSE`)
- Bundled OpenSSL binaries: [Apache-2.0](https://www.openssl.org/source/license.html) — see `NOTICE`
