(in-package #:cl-stack-ssl/tests)

;;; TLS defaults on cl+ssl's global SSL_CTX (2026-12): TLS 1.2 floor,
;;; forward-secret AEAD suites for TLS 1.2, OpenSSL 3.5's key-share groups
;;; (X25519MLKEM768 first). Checked on real loopback handshakes.

(defun %handle (tls) (ssl-stream-handle tls))

(defun %negotiated (tls)
  (let ((ssl (%handle tls)))
    (list :version (ssl-version-name ssl)
          :cipher (ssl-cipher-name ssl)
          :group (ssl-group-name ssl))))

(defun %legacy-suite-p (name)
  "A TLS 1.2 suite without ECDHE or without an AEAD."
  (and (not (eql 0 (search "TLS_" name)))
       (not (and (eql 0 (search "ECDHE-" name))
                 (or (search "GCM" name) (search "CHACHA20" name))))))

(defmacro with-client-context ((&rest make-context-args) &body body)
  "BODY with a fresh global SSL_CTX from cl+ssl:make-context (no verify), then
MAKE-CONTEXT-ARGS applied; the server thread keeps the process default."
  `(let ((ctx (cl+ssl:make-context :verify-mode cl+ssl:+ssl-verify-none+
                                   :verify-location nil ,@make-context-args)))
     (unwind-protect (cl+ssl:with-global-context (ctx) ,@body)
       (cl+ssl:ssl-ctx-free ctx))))

(deftest global-context-defaults
  (ok (eq t *tls-defaults*))
  (ok (= +tls1-2-version+ (ssl-ctx-min-proto-version :global)) "TLS 1.2 minimum")
  (let ((names (ssl-ctx-cipher-names :global)))
    (ok (member "TLS_AES_256_GCM_SHA384" names :test #'string=) "TLS 1.3 suites kept")
    (ok (member "ECDHE-RSA-AES256-GCM-SHA384" names :test #'string=))
    (ok (member "ECDHE-ECDSA-CHACHA20-POLY1305" names :test #'string=))
    (ok (notany #'%legacy-suite-p names) "no RSA key exchange, no CBC suites")))

(deftest loopback-negotiates-hybrid-pq-group
  (let ((client (%call-with-tls-pair (lambda (tls) (%negotiated tls)) #'%negotiated)))
    (ok (equal "TLSv1.3" (getf client :version)))
    (ok (equal "X25519MLKEM768" (getf client :group)) "hybrid ML-KEM key share first")
    (ok (equal "TLS_AES_256_GCM_SHA384" (getf client :cipher)))))

(deftest loopback-tls-1.2-is-ecdhe-aead
  ;; A TLS 1.2-only client: the server picks a forward-secret AEAD suite.
  (with-client-context ()
    (ok (= 1 (ssl-ctx-set-max-proto-version cl+ssl::*ssl-global-context* +tls1-2-version+)))
    (let ((client (%call-with-tls-pair (lambda (tls) (%negotiated tls)) #'%negotiated)))
      (ok (equal "TLSv1.2" (getf client :version)))
      (ok (equal "ECDHE-RSA-AES256-GCM-SHA384" (getf client :cipher)))
      (ok (string-equal "X25519" (getf client :group))))))

(deftest loopback-refuses-legacy-suites
  ;; A client offering only static-RSA CBC: the server has nothing in common.
  (with-client-context (:cipher-list "AES256-SHA")
    (ssl-ctx-set-max-proto-version cl+ssl::*ssl-global-context* +tls1-2-version+)
    (ok (signals (%call-with-tls-pair (lambda (tls) (%negotiated tls)) #'%negotiated)
                 'error))))

(deftest apply-tls-defaults-on-a-context
  (with-client-context ()
    (let ((ctx cl+ssl::*ssl-global-context*))
      (ok (some #'%legacy-suite-p (ssl-ctx-cipher-names ctx)) "OpenSSL's own list")
      (ok (eq ctx (apply-tls-defaults :context ctx)))
      (ok (notany #'%legacy-suite-p (ssl-ctx-cipher-names ctx)))
      (ok (= +tls1-2-version+ (ssl-ctx-min-proto-version ctx)))
      (apply-tls-defaults :context ctx :groups "X25519:secp384r1")
      (let ((client (%call-with-tls-pair (lambda (tls) (%negotiated tls)) #'%negotiated)))
        (ok (string-equal "X25519" (getf client :group)) ":groups sets the key shares"))
      (ok (signals (apply-tls-defaults :context ctx :groups "no-such-group")
                   'tls-defaults-error)))))

(deftest current-global-context-follows-with-global-context
  (cl+ssl:ensure-initialized)
  (let ((default (current-global-context)))
    (ok (cffi:pointerp default) "the process default once cl+ssl is initialized")
    (with-client-context ()
      (let ((ctx (current-global-context)))
        (ok (and ctx (not (cffi:pointer-eq ctx default))) "WITH-GLOBAL-CONTEXT's context")
        (testing "another thread sees the default until it binds the context"
          (let ((seen (bt2:join-thread
                       (bt2:make-thread
                        (lambda ()
                          (list (current-global-context)
                                (cl+ssl:with-global-context (ctx) (current-global-context))))))))
            (ok (cffi:pointer-eq default (first seen)))
            (ok (cffi:pointer-eq ctx (second seen)))))))
    (ok (cffi:pointer-eq default (current-global-context)) "the default again outside")))
