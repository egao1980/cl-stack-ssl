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
           #:+ssl-mode-accept-moving-write-buffer+))
