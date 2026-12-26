(in-package #:cl-stack-ssl)

;;; TLS defaults for cl+ssl's global SSL_CTX (2026-12; reasons and sources in
;;; cl-stack docs/capabilities/crypto.md "Algorithm defaults (2026-12)").
;;;
;;; - TLS 1.2 is the floor (OpenSSL 3.5 already refuses 1.0 / 1.1 at its
;;;   default security level; this makes it explicit).
;;; - TLS 1.2 suites: ECDHE key exchange with AES-GCM or ChaCha20-Poly1305
;;;   only. OpenSSL's DEFAULT list still has RSA key exchange and CBC suites.
;;; - TLS 1.3 suites and key-share groups stay OpenSSL 3.5's: the hybrid
;;;   X25519MLKEM768 first, then X25519 / P-256 ("?*X25519MLKEM768 / ?*X25519:
;;;   ?secp256r1 / ..."). Nothing here overrides them unless :GROUPS is given.
;;;
;;; Opt out: (setf cl-stack-ssl:*tls-defaults* nil) before loading, or
;;; CL_STACK_SSL_NO_TLS_DEFAULTS=1. A context of your own (cl+ssl:make-context)
;;; gets them with (apply-tls-defaults :context ctx).

(defvar *tls-defaults* t
  "When true, loading cl-stack-ssl (and starting a saved image) applies
APPLY-TLS-DEFAULTS to cl+ssl's global SSL_CTX.")

(defconstant +tls1-2-version+ #x0303)
(defconstant +tls1-3-version+ #x0304)

(defparameter +tls-1.2-cipher-list+ "ECDHE+AESGCM:ECDHE+CHACHA20"
  "TLS 1.2 suites: forward-secret key exchange, AEAD record protection.")

(define-condition tls-defaults-error (error)
  ((message :initarg :message :reader tls-defaults-error-message))
  (:report (lambda (c s)
             (format s "cl-stack-ssl TLS defaults: ~a" (tls-defaults-error-message c)))))

(defconstant +ssl-ctrl-set-groups-list+ 92)
(defconstant +ssl-ctrl-set-min-proto-version+ 123)
(defconstant +ssl-ctrl-set-max-proto-version+ 124)
(defconstant +ssl-ctrl-get-min-proto-version+ 130)

(defcfun-overlay :ssl ("SSL_CTX_ctrl" %ssl-ctx-ctrl) :long
  (ctx :pointer) (cmd :int) (larg :long) (parg :pointer))
(defcfun-overlay :ssl ("SSL_CTX_set_cipher_list" %ssl-ctx-set-cipher-list) :int
  (ctx :pointer) (list :string))
(defcfun-overlay :ssl ("SSL_CTX_get_ciphers" %ssl-ctx-get-ciphers) :pointer (ctx :pointer))
(defcfun-overlay :crypto ("OPENSSL_sk_num" %sk-num) :int (sk :pointer))
(defcfun-overlay :crypto ("OPENSSL_sk_value" %sk-value) :pointer (sk :pointer) (i :int))
(defcfun-overlay :ssl ("SSL_CIPHER_get_name" %ssl-cipher-get-name) :string (cipher :pointer))
(defcfun-overlay :ssl ("SSL_get_current_cipher" %ssl-get-current-cipher) :pointer (ssl :pointer))
(defcfun-overlay :ssl ("SSL_get_version" %ssl-get-version) :string (ssl :pointer))
(defcfun-overlay (:ssl :optional) ("SSL_get0_group_name" %ssl-get0-group-name) :pointer (ssl :pointer))

(defun %tls-defaults-fail (what)
  (error 'tls-defaults-error
         :message (format nil "~a~@[ (~{~a~^; ~})~]" what (ssl-error-queue))))

(defun ssl-ctx-set-max-proto-version (context version)
  "Highest protocol VERSION (+TLS1-2-VERSION+ ...) for CONTEXT. → 1 on success."
  (%ssl-ctx-ctrl (%resolve-ctx context) +ssl-ctrl-set-max-proto-version+ version
                 (cffi:null-pointer)))

(defun ssl-ctx-min-proto-version (context)
  "Lowest protocol version CONTEXT (:global or an SSL_CTX) allows; 0 = any."
  (%ssl-ctx-ctrl (%resolve-ctx context) +ssl-ctrl-get-min-proto-version+ 0
                 (cffi:null-pointer)))

(defun ssl-ctx-cipher-names (context)
  "Names of the suites CONTEXT offers, TLS 1.3 ones first."
  (let ((sk (%ssl-ctx-get-ciphers (%resolve-ctx context))))
    (unless (cffi:null-pointer-p sk)
      (loop for i below (%sk-num sk)
            collect (%ssl-cipher-get-name (%sk-value sk i))))))

(defun apply-tls-defaults (&key (context :global) (min-version +tls1-2-version+)
                                (cipher-list +tls-1.2-cipher-list+) groups)
  "Set the stack's TLS defaults on CONTEXT (:global = cl+ssl's global SSL_CTX,
or an SSL_CTX pointer): MIN-VERSION, the TLS 1.2 CIPHER-LIST, and GROUPS when
given (an OpenSSL groups string such as \"X25519MLKEM768:X25519\"; NIL keeps
OpenSSL's default list, hybrid ML-KEM first). NIL for MIN-VERSION or
CIPHER-LIST leaves that setting alone. → the SSL_CTX pointer. Signals
TLS-DEFAULTS-ERROR when OpenSSL rejects a value."
  (let ((ctx (%resolve-ctx context)))
    (when min-version
      (with-openssl-call ("SSL_CTX_set_min_proto_version"
                          :fail (lambda (ret)
                                  (declare (ignore ret))
                                  (%tls-defaults-fail (format nil "minimum version #x~x" min-version))))
        (%ssl-ctx-ctrl ctx +ssl-ctrl-set-min-proto-version+ min-version (cffi:null-pointer))))
    (when cipher-list
      (with-openssl-call ("SSL_CTX_set_cipher_list"
                          :fail (lambda (ret)
                                  (declare (ignore ret))
                                  (%tls-defaults-fail (format nil "cipher list ~s" cipher-list))))
        (%ssl-ctx-set-cipher-list ctx cipher-list)))
    (when groups
      (cffi:with-foreign-string (s groups)
        (with-openssl-call ("SSL_CTX_set1_groups_list"
                            :fail (lambda (ret)
                                    (declare (ignore ret))
                                    (%tls-defaults-fail (format nil "groups ~s" groups))))
          (%ssl-ctx-ctrl ctx +ssl-ctrl-set-groups-list+ 0 s))))
    ctx))

(defun ssl-version-name (ssl)
  "Protocol of a connected SSL*, e.g. \"TLSv1.3\"."
  (%ssl-get-version ssl))

(defun ssl-cipher-name (ssl)
  "Suite of a connected SSL*, e.g. \"TLS_AES_256_GCM_SHA384\"; NIL before the handshake."
  (let ((c (%ssl-get-current-cipher ssl)))
    (unless (cffi:null-pointer-p c) (%ssl-cipher-get-name c))))

(defun ssl-group-name (ssl)
  "Key-exchange group of a connected SSL*, or NIL if absent or unavailable
on this OpenSSL (SSL_get0_group_name was added in 3.2)."
  (when (%overlay-foreign-symbol-pointer "SSL_get0_group_name")
    (let ((p (%ssl-get0-group-name ssl)))
      (unless (cffi:null-pointer-p p) (cffi:foreign-string-to-lisp p)))))

(defun current-global-context ()
  "The SSL_CTX cl+ssl uses in this thread now: the one CL+SSL:WITH-GLOBAL-CONTEXT
binds, else the process default (NIL before cl+ssl is initialized). Code that
hands TLS work to another thread passes it there and binds it again with
WITH-GLOBAL-CONTEXT (#45)."
  (%cl+ssl-value "*SSL-GLOBAL-CONTEXT*"))

(defun %auto-apply-tls-defaults ()
  (when (and *tls-defaults* (not (%env "CL_STACK_SSL_NO_TLS_DEFAULTS")))
    (apply-tls-defaults)))

(eval-when (:load-toplevel :execute)
  (%auto-apply-tls-defaults))
