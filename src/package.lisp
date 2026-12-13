(defpackage #:cl-stack-ssl
  (:use #:cl)
  (:export #:+openssl-version+
           #:ensure-ssl
           #:*auto-system-cert-store*
           #:*system-cert-store*
           #:system-cert-store-error
           #:system-cert-store-error-message
           #:discover-system-cert-store
           #:ensure-system-cert-store
           #:ssl-ctx-use-system-cert-store
           #:forget-ssl-state
           #:restore-ssl-state
           ;; SSL I/O surface (src/ssl-io.lisp)
           #:check-ssl-io-surface
           #:ssl-stream-handle
           #:ssl-read
           #:ssl-write
           #:ssl-get-error
           #:ssl-pending
           #:ssl-set-mode
           #:ssl-shutdown
           #:ssl-free
           #:ssl-peer-certificate
           #:ssl-error-name
           #:ssl-error-queue
           #:ssl-io-error
           #:ssl-io-error-operation
           #:ssl-io-error-ret
           #:ssl-io-error-code
           #:ssl-io-error-queue
           #:signal-ssl-io-error
           #:+ssl-error-none+
           #:+ssl-error-ssl+
           #:+ssl-error-want-read+
           #:+ssl-error-want-write+
           #:+ssl-error-want-x509-lookup+
           #:+ssl-error-syscall+
           #:+ssl-error-zero-return+
           #:+ssl-error-want-connect+
           #:+ssl-error-want-accept+
           #:+ssl-mode-enable-partial-write+
           #:+ssl-mode-accept-moving-write-buffer+
           ;; TLS defaults (src/tls-defaults.lisp)
           #:*tls-defaults*
           #:+tls1-2-version+
           #:+tls1-3-version+
           #:+tls-1.2-cipher-list+
           #:tls-defaults-error
           #:tls-defaults-error-message
           #:apply-tls-defaults
           #:ssl-ctx-min-proto-version
           #:ssl-ctx-set-max-proto-version
           #:ssl-ctx-cipher-names
           #:ssl-version-name
           #:ssl-cipher-name
           #:ssl-group-name
           #:current-global-context))
