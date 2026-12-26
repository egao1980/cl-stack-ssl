(in-package #:cl-stack-ssl)

;;; One way to make the SSL_CTX of a TLS server (http-server-protocol#112).

(defcfun-overlay :ssl ("SSL_CTX_set_session_id_context" %ssl-ctx-set-session-id-context)
    :int
  (ctx :pointer) (sid :pointer) (length :unsigned-int))

(defcfun-overlay :ssl ("SSL_CTX_check_private_key" %ssl-ctx-check-private-key) :int
  (ctx :pointer))

(defun %server-verify-mode (client-verify)
  (ecase client-verify
    ((nil) cl+ssl:+ssl-verify-none+)
    (:optional cl+ssl:+ssl-verify-peer+)
    (:required (logior cl+ssl:+ssl-verify-peer+
                       cl+ssl:+ssl-verify-fail-if-no-peer-cert+))))

(defun %set-session-id-context (ctx)
  "A server that asks for client certificates needs one: without it OpenSSL ends
the handshake of a client that resumes a session."
  (cffi:with-foreign-string ((sid length) "cl-stack-ssl" :null-terminated-p nil)
    (with-openssl-call ("SSL_CTX_set_session_id_context")
      (%ssl-ctx-set-session-id-context ctx sid length))))

(defun %server-context-fail (format &rest args)
  (error 'tls-error :reason (format nil "server context: ~?" format args)))

(defun make-tls-server-context (&key certificate key client-ca
                                  (client-verify (and client-ca :required)))
  "A new SSL_CTX for a TLS server, with APPLY-TLS-DEFAULTS.  The caller frees it
(CL+SSL:SSL-CTX-FREE).
CERTIFICATE, KEY: PEM files of the server's chain and private key, both or
neither (they are then set on each stream).
CLIENT-CA: PEM file of the CAs a client certificate must chain to.
CLIENT-VERIFY: :REQUIRED (no handshake without one), :OPTIONAL (asked for,
checked when sent) or NIL (not asked for).  Not NIL needs CLIENT-CA.
Signals a TLS-ERROR for a missing or bad file, or a key of another certificate."
  (check-type client-verify (member nil :optional :required))
  (when (and client-verify (null client-ca))
    (%server-context-fail ":client-verify ~S needs :client-ca" client-verify))
  (unless (eq (null certificate) (null key))
    (%server-context-fail "needs both :certificate and :key"))
  ;; cl+ssl's MAKE-CONTEXT takes a missing certificate or key without a word.
  (dolist (file (list certificate key client-ca))
    (when (and file (not (probe-file file)))
      (%server-context-fail "file not found: ~A" file)))
  (let ((ctx (handler-case
                 (apply #'cl+ssl:make-context
                        :verify-mode (%server-verify-mode client-verify)
                        :verify-location (and client-ca (uiop:native-namestring client-ca))
                        (and certificate
                             (list :certificate-chain-file (uiop:native-namestring certificate)
                                   :private-key-file (uiop:native-namestring key))))
               (error (e)
                 (error 'tls-error :cause e
                                   :reason (format nil "server context: ~A"
                                                   (%condition-text e))))))
        (ok nil))
    (unwind-protect
         (progn (when certificate
                  (with-openssl-call ("SSL_CTX_check_private_key"
                                      :fail (lambda (ret)
                                              (declare (ignore ret))
                                              (%server-context-fail
                                               "~A and ~A are not a certificate and its key~@[ (~{~A~^; ~})~]"
                                               certificate key (ssl-error-queue))))
                    (%ssl-ctx-check-private-key ctx)))
           (apply-tls-defaults :context ctx)
           (when client-verify
             (%set-session-id-context ctx))
           (setf ok t)
           ctx)
      (unless ok
        (cl+ssl:ssl-ctx-free ctx)))))
