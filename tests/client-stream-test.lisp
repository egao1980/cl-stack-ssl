(in-package #:cl-stack-ssl/tests)

;;; MAKE-TLS-CLIENT-STREAM and the TLS conditions (#60), against a loopback
;;; cl+ssl server with tests/certs/server.crt: self-signed (so it is its own
;;; CA file), CN and SAN localhost, SAN IP 127.0.0.1.

(defun %with-loopback (server-fn client-fn)
  "SERVER-FN gets the accepted socket's stream in a thread, CLIENT-FN the
connected socket's stream here. → CLIENT-FN's value and SERVER-FN's (or the
condition it signalled)."
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                                        :element-type '(unsigned-byte 8)))
         (port (usocket:get-local-port listener))
         (server-result nil)
         (server
           (bt2:make-thread
            (lambda ()
              (setf server-result
                    (handler-case
                        (let ((conn (usocket:socket-accept listener)))
                          (unwind-protect (funcall server-fn (usocket:socket-stream conn))
                            (ignore-errors (usocket:socket-close conn))))
                      (error (e) e))))
            :name "cl-stack-ssl client-stream test server")))
    (unwind-protect
         (let* ((conn (usocket:socket-connect "127.0.0.1" port
                                              :element-type '(unsigned-byte 8)))
                (value (unwind-protect (funcall client-fn (usocket:socket-stream conn))
                         (ignore-errors (usocket:socket-close conn)))))
           (bt2:join-thread server)
           (values value server-result))
      (usocket:socket-close listener))))

(defun %tls-pong (socket-stream &key context)
  "Serve TLS on SOCKET-STREAM with the test certificate, on CONTEXT when given:
read \"ping\", answer \"pong\"."
  (flet ((serve ()
           (let ((tls (cl+ssl:make-ssl-server-stream socket-stream
                                                     :certificate (%cert "server.crt")
                                                     :key (%cert "server.key"))))
             (unwind-protect (%ping-pong-server tls)
               (ignore-errors (close tls))))))
    (if context
        (cl+ssl:with-global-context (context) (serve))
        (serve))))

(defun %ping-stream (tls)
  (write-sequence (%bytes "ping") tls)
  (force-output tls)
  (let ((in (make-array 4 :element-type '(unsigned-byte 8))))
    (read-sequence in tls)
    (%string in)))

(defun %client (socket-stream &rest args)
  "MAKE-TLS-CLIENT-STREAM on SOCKET-STREAM with ARGS, then a ping.
→ the answer, or the condition it signalled."
  (handler-case
      (let ((tls (apply #'make-tls-client-stream socket-stream args)))
        (unwind-protect (%ping-stream tls)
          (ignore-errors (close tls))))
    (error (e) e)))

(deftest client-stream-verifies-host-and-chain
  (multiple-value-bind (client server)
      (%with-loopback #'%tls-pong
                      (lambda (s) (%client s :hostname "localhost" :ca-file (%cert "server.crt"))))
    (ok (equal "pong" client) "CA file, host name: verified, data flows")
    (ok (equal "ping" server))))

(deftest client-stream-checks-an-ip-literal
  (ok (equal "pong" (%with-loopback
                     #'%tls-pong
                     (lambda (s) (%client s :hostname "127.0.0.1" :ca-file (%cert "server.crt")))))
      "an IP host name matches the certificate's IP address entry"))

(deftest client-stream-refuses-another-host
  (let ((e (%with-loopback #'%tls-pong
                           (lambda (s) (%client s :hostname "example.org"
                                                  :ca-file (%cert "server.crt"))))))
    (ok (typep e 'ssl-verify-error) "a certificate for another name")
    (ok (typep e 'tls-error) "verification failures are TLS errors")
    (ok (equal "example.org" (tls-error-hostname e)))
    (ok (search "example.org" (tls-error-reason e)))
    (ok (null (ssl-verify-error-code e)) "the chain itself verified"))
  (let ((e (%with-loopback #'%tls-pong
                           (lambda (s) (%client s :hostname "10.0.0.1"
                                                  :ca-file (%cert "server.crt"))))))
    (ok (typep e 'ssl-verify-error) "another IP address")))

(deftest client-stream-refuses-an-untrusted-chain
  ;; no CA file: the OS trust store, which does not hold the test certificate
  (let ((e (%with-loopback #'%tls-pong
                           (lambda (s) (%client s :hostname "localhost")))))
    (ok (typep e 'ssl-verify-error))
    (ok (eql 18 (ssl-verify-error-code e)) "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT")
    (ok (stringp (tls-error-reason e)))))

(deftest client-stream-chain-only-skips-the-name
  ;; :verify :chain (#63): the chain is checked, the host name is not
  (flet ((chain (&rest args)
           (%with-loopback #'%tls-pong
                           (lambda (s) (apply #'%client s :verify :chain
                                                          :ca-file (%cert "server.crt") args)))))
    (ok (equal "pong" (chain :hostname "example.org"))
        "good chain, wrong name: accepted under :chain")
    (ok (equal "pong" (chain :hostname "10.0.0.1")) "another IP address too")
    (ok (equal "pong" (chain)) "no host name needed")
    (ok (typep (%with-loopback #'%tls-pong
                               (lambda (s) (%client s :verify :required :hostname "example.org"
                                                      :ca-file (%cert "server.crt"))))
               'ssl-verify-error)
        "the same server under :required: the name check fails")))

(deftest client-stream-chain-only-checks-the-chain
  ;; no CA file: the OS trust store does not hold the test certificate
  (let ((e (%with-loopback #'%tls-pong
                           (lambda (s) (%client s :verify :chain :hostname "localhost")))))
    (ok (typep e 'ssl-verify-error) "untrusted chain refused under :chain")
    (ok (eql 18 (ssl-verify-error-code e)) "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT"))
  (ok (typep (%with-loopback #'%tls-pong (lambda (s) (%client s :verify :chain)))
             'ssl-verify-error)
      "and with no host name")
  (ok (typep (%with-loopback #'%tls-pong
                             (lambda (s) (%client s :verify :required :hostname "localhost")))
             'ssl-verify-error)
      "untrusted chain refused under :required"))

(deftest client-stream-verify-off-only-when-asked
  (ok (equal "pong" (%with-loopback #'%tls-pong
                                    (lambda (s) (%client s :verify nil))))
      ":verify nil: no chain or name check, no host name needed")
  (ok (signals (make-tls-client-stream 0) 'error)
      "verification on and no host name: refused before any I/O")
  (let ((e (handler-case (make-tls-client-stream 0) (error (e) e))))
    (ok (not (typep e 'tls-error)) "a call mistake, not a TLS failure")
    (ok (search "HOSTNAME" (princ-to-string e)) "and it says what is missing"))
  (ok (signals (make-tls-client-stream 0 :hostname "localhost" :verify :sometimes) 'type-error)))

(deftest client-stream-names-a-failed-handshake
  (let ((e (%with-loopback
            (lambda (s)
              ;; not TLS: a plain-text answer to the ClientHello
              (write-sequence (%bytes (format nil "HTTP/1.0 400 Bad~c~c~c~c"
                                              #\Return #\Newline #\Return #\Newline))
                              s)
              (finish-output s))
            (lambda (s) (%client s :hostname "localhost" :ca-file (%cert "server.crt"))))))
    (ok (typep e 'tls-handshake-error))
    (ok (typep e 'tls-error))
    (ok (typep (tls-error-cause e) 'cl+ssl-error) "cl+ssl's condition is kept")
    (ok (stringp (tls-error-reason e)))))

(deftest client-stream-ca-file-context-keeps-tls-defaults
  ;; A server that offers only TLS 1.2 with RSA key exchange: the stack's
  ;; defaults refuse it, a bare cl+ssl context accepts it.
  (let ((server-ctx (cl+ssl:make-context :verify-mode cl+ssl:+ssl-verify-none+
                                         :cipher-list "AES128-GCM-SHA256")))
    (ssl-ctx-set-max-proto-version server-ctx +tls1-2-version+)
    (unwind-protect
         (let ((serve (lambda (s) (%tls-pong s :context server-ctx))))
           (ok (typep (%with-loopback serve
                                      (lambda (s) (%client s :hostname "localhost"
                                                             :ca-file (%cert "server.crt"))))
                      'tls-handshake-error)
               "CA-FILE context: TLS 1.2 floor and ECDHE suites still apply")
           (let ((bare (cl+ssl:make-context :verify-location (%cert "server.crt")
                                            :verify-mode cl+ssl:+ssl-verify-none+)))
             (unwind-protect
                  (ok (equal "pong" (%with-loopback serve
                                                    (lambda (s) (%client s :hostname "localhost"
                                                                           :context bare))))
                      "a caller's own CONTEXT is used as given")
               (cl+ssl:ssl-ctx-free bare))))
      (cl+ssl:ssl-ctx-free server-ctx))))

(deftest client-stream-takes-a-ca-file-or-a-context
  (ok (signals (make-tls-client-stream 0 :hostname "localhost"
                                         :ca-file (%cert "server.crt")
                                         :context (current-global-context))
               'error)))

(deftest client-stream-missing-ca-file
  (let ((e (handler-case (make-tls-client-stream 0 :hostname "localhost"
                                                   :ca-file "/nonexistent/ca.pem")
             (error (e) e))))
    (ok (typep e 'tls-error) "a CA file OpenSSL cannot load")
    (ok (search "ca.pem" (tls-error-reason e)))))
