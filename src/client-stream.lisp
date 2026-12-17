(in-package #:cl-stack-ssl)

;;; Client streams for wire clients (#60): database, cache, broker and mail
;;; clients wrap their socket with MAKE-TLS-CLIENT-STREAM instead of calling
;;; cl+ssl and naming its unexported conditions. The server is checked by
;;; default (chain and host name); a handshake that fails signals a
;;; TLS-ERROR. The stream is a cl+ssl stream: reads and writes on it signal
;;; cl+ssl's own conditions (type CL+SSL-ERROR) and the socket's.

(define-condition tls-handshake-error (tls-error)
  ()
  (:report (lambda (c s)
             (format s "TLS handshake~@[ with ~a~] failed~@[: ~a~]"
                     (tls-error-hostname c) (tls-error-reason c))))
  (:documentation "MAKE-TLS-CLIENT-STREAM's handshake failed for a reason other
than the server's certificate: a peer that does not speak TLS, no common
protocol version or cipher suite, a reset. TLS-ERROR-CAUSE holds cl+ssl's
condition."))

(defun %condition-text (condition)
  (string-trim '(#\Space #\Newline #\Return)
               (handler-case (princ-to-string condition)
                 (error () (string (type-of condition))))))

(defun %ca-file-context (ca-file hostname)
  "A new SSL_CTX that trusts only the certificates of CA-FILE, with the stack's
TLS defaults. The caller frees it."
  (let ((ctx (handler-case
                 (cl+ssl:make-context :verify-location (uiop:native-namestring ca-file)
                                      :verify-mode cl+ssl:+ssl-verify-none+)
               (error (e)
                 (error 'tls-error
                        :hostname hostname :cause e
                        :reason (format nil "CA file ~a not loaded: ~a"
                                        ca-file (%condition-text e))))))
        (ok nil))
    (unwind-protect
         (progn (apply-tls-defaults :context ctx)
                (setf ok t)
                ctx)
      (unless ok
        (cl+ssl:ssl-ctx-free ctx)))))

(defun %open-client-stream (socket hostname verify)
  "cl+ssl's client handshake on SOCKET in the current global context, sending
HOSTNAME as SNI unless it is an IP address; then SSL-VERIFY-PEER with VERIFY.
cl+ssl's failures become TLS-ERRORs; the stream is closed when the check fails."
  (let ((stream
          (handler-case
              (cl+ssl:make-ssl-client-stream
               socket :hostname (and hostname (not (%ip-address-text hostname)) hostname)
                      :verify nil)
            (cl+ssl:ssl-error-verify (e)
              ;; a context of the caller's with SSL_VERIFY_PEER refused the chain
              (let ((code (cl+ssl:ssl-error-code e)))
                (error 'ssl-verify-error :hostname hostname :code code :cause e
                                         :reason (verify-error-string code))))
            (cl+ssl-error (e)
              (error 'tls-handshake-error :hostname hostname :cause e
                                          :reason (%condition-text e)))))
        (checked nil))
    (unwind-protect
         (progn (ssl-verify-peer (ssl-stream-handle stream) hostname :mode verify)
                (setf checked t)
                stream)
      (unless checked
        (ignore-errors (close stream :abort t))))))

(defun make-tls-client-stream (socket &key hostname (verify :required) ca-file context)
  "Run a TLS client handshake on SOCKET and return the TLS stream, a binary
\(unsigned-byte 8) cl+ssl stream. SOCKET is a socket descriptor (an integer,
which stays the caller's to close) or a socket stream (closed with the TLS
stream). A socket timeout or deadline applies to the handshake as to any read.

HOSTNAME: the server's name, sent as SNI, or an IP address literal (sent as no
SNI). VERIFY :REQUIRED (the default) needs a certificate that chains to a
trusted CA and names HOSTNAME (a DNS name, RFC 6125, or an IP address entry);
:OPTIONAL checks the certificate only when the server sends one; :CHAIN needs
a certificate that chains to a trusted CA and does not check the name; NIL
checks nothing. With VERIFY :REQUIRED or :OPTIONAL, HOSTNAME is required: no
server is accepted unchecked unless VERIFY NIL says so. :CHAIN needs no
HOSTNAME; one given still goes out as SNI.

:CHAIN (like libmysqlclient VERIFY_CA, libpq verify-ca) trusts every
certificate the trusted CAs issued, for any host. It fits a private CA that
signs only the one service you connect to (a database's own CA, with CA-FILE),
whose certificate does not name the host. With the OS trust store it would
accept any server holding any public certificate: use :REQUIRED there.

Trust: the OS trust store and the stack's TLS defaults (TLS 1.2 floor, ECDHE
and AEAD suites) of cl+ssl's global context; CA-FILE, a PEM file, trusts only
its certificates, on a new context with the same defaults; CONTEXT, an SSL_CTX
of the caller's (CL+SSL:MAKE-CONTEXT, client certificates), is used as given.

Signals SSL-VERIFY-ERROR when the server's certificate is refused,
TLS-HANDSHAKE-ERROR when the handshake fails otherwise, TLS-ERROR when CA-FILE
cannot be loaded; all are TLS-ERRORs. The socket's own conditions (a timeout,
a reset) pass through."
  (check-type verify (member nil :optional :required :chain))
  (check-type hostname (or null string))
  (when (and (member verify '(:required :optional))
             (or (null hostname) (zerop (length hostname))))
    (error "MAKE-TLS-CLIENT-STREAM: VERIFY ~s needs the server's HOSTNAME; pass :VERIFY :CHAIN to check the chain only, or :VERIFY NIL to connect without checking the server"
           verify))
  (when (and ca-file context)
    (error "MAKE-TLS-CLIENT-STREAM: give CA-FILE or CONTEXT, not both"))
  (when (and hostname (zerop (length hostname)))
    (setf hostname nil))
  (cond (ca-file
         (cl+ssl:with-global-context ((%ca-file-context ca-file hostname) :auto-free-p t)
           (%open-client-stream socket hostname verify)))
        (context
         (cl+ssl:with-global-context (context)
           (%open-client-stream socket hostname verify)))
        (t (%open-client-stream socket hostname verify))))
