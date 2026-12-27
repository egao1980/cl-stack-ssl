(in-package #:cl-stack-ssl/tests)

;;; Client handshake surface (src/handshake.lisp, #48): a client SSL* made and
;;; driven here with no cl+ssl stream, against a cl+ssl server stream
;;; (%CALL-WITH-TLS-PAIR's server side, ssl-io-test.lisp).

(defun %call-with-socket-fd (socket function)
  "Call FUNCTION with the descriptor of the usocket SOCKET, usable during the
   call. On Miser cl+ssl:stream-fd answers the stream itself (#66)."
  #+miser (miser-socket:with-socket-descriptor (fd (usocket:socket socket))
            (funcall function fd))
  #-miser (funcall function (cl+ssl:stream-fd (usocket:socket-stream socket))))

(defun %call-with-raw-client (context hostname alpn server-fn client-fn)
  "A cl+ssl server stream runs SERVER-FN in a thread. Here: an SSL* on
   CONTEXT over the socket's descriptor, SNI HOSTNAME, ALPN offer ALPN, its
   handshake run with SSL-CONNECT; then CLIENT-FN gets the SSL*.
   → CLIENT-FN's value and SERVER-FN's (or the condition it signalled)."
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
                          (unwind-protect
                               (let ((tls (cl+ssl:make-ssl-server-stream
                                           (usocket:socket-stream conn)
                                           :certificate (%cert "server.crt")
                                           :key (%cert "server.key"))))
                                 (unwind-protect (funcall server-fn tls)
                                   (ignore-errors (close tls))))
                            (ignore-errors (usocket:socket-close conn))))
                      (error (e) e))))
            :name "cl-stack-ssl handshake test server")))
    (unwind-protect
         (let* ((conn (usocket:socket-connect "127.0.0.1" port
                                              :element-type '(unsigned-byte 8)))
                (value
                  (unwind-protect
                       (%call-with-socket-fd
                        conn
                        (lambda (fd)
                          (let ((ssl (ssl-new context)))
                            (unwind-protect
                                 (progn
                                   (ssl-set-fd ssl fd)
                                   (when hostname (ssl-set-hostname ssl hostname))
                                   (when alpn (ssl-set-alpn-protocols ssl alpn))
                                   (ssl-set-connect-state ssl)
                                   (multiple-value-bind (ret err) (%retrying ssl (lambda () (ssl-connect ssl)))
                                     (unless (eql ret 1)
                                       (error "handshake: ~a ~a~{~%  ~a~}" ret err (ssl-error-queue))))
                                   (funcall client-fn ssl))
                              (ssl-shutdown ssl)
                              (ssl-free ssl)))))
                    (ignore-errors (usocket:socket-close conn)))))
           (bt2:join-thread server)
           (values value server-result))
      (usocket:socket-close listener))))

(defun %ping-pong-server (tls)
  (let ((buf (make-array 4 :element-type '(unsigned-byte 8))))
    (read-sequence buf tls)
    (write-sequence (%bytes "pong") tls)
    (finish-output tls)
    (%string buf)))

(defun %ping (ssl)
  (let ((out (%bytes "ping"))
        (in (make-array 4 :element-type '(unsigned-byte 8))))
    (%retrying ssl (lambda () (ssl-write ssl out)))
    (%string in (%retrying ssl (lambda () (ssl-read ssl in))))))

(defun %trusting-context ()
  "A client context that trusts the test server's self-signed certificate."
  (cl+ssl:make-context :verify-location (%cert "server.crt")
                       :verify-mode cl+ssl:+ssl-verify-none+))

(deftest handshake-surface-on-a-descriptor
  #+abcl (skip "ABCL has no file descriptor for a socket stream; memory-bios-carry-a-handshake covers the client SSL* surface")
  #-abcl
  (let ((ctx (%trusting-context)))
    (unwind-protect
         (multiple-value-bind (client server)
             (%call-with-raw-client
              ctx "localhost" '("h2" "http/1.1")
              #'%ping-pong-server
              (lambda (ssl)
                (list (ssl-verify-peer ssl "localhost")
                      (ssl-verify-result ssl)
                      (ssl-selected-alpn-protocol ssl)
                      (%ping ssl)
                      (handler-case (ssl-verify-peer ssl "other.test")
                        (ssl-verify-error (e) e)))))
           (destructuring-bind (verified result alpn reply wrong-host) client
             (ok (eq t verified) "verified for localhost")
             (ok (eql 0 result) "X509_V_OK")
             (ok (null alpn) "cl+ssl's server selects no ALPN protocol")
             (ok (equal "pong" reply))
             (ok (typep wrong-host 'ssl-verify-error) "another host name is refused")
             (ok (and (typep wrong-host 'ssl-verify-error)
                      (equal "other.test" (ssl-verify-error-hostname wrong-host))))
             (ok (equal "ping" server))))
      (cl+ssl:ssl-ctx-free ctx))))

(deftest verify-peer-refuses-an-untrusted-chain
  #+abcl (skip "ABCL has no file descriptor for a socket stream; memory-bios-carry-a-handshake covers SSL-VERIFY-PEER")
  #-abcl
  (let ((ctx (cl+ssl:make-context :verify-mode cl+ssl:+ssl-verify-none+)))
    (unwind-protect
         (let ((client (%call-with-raw-client
                        ctx "localhost" nil #'%ping-pong-server
                        (lambda (ssl)
                          (prog1 (list (handler-case (ssl-verify-peer ssl "localhost")
                                         (ssl-verify-error (e) e))
                                       (ssl-verify-peer ssl "localhost" :mode nil))
                            (%ping ssl))))))
           (destructuring-bind (refused unchecked) client
             (ok (typep refused 'ssl-verify-error))
             (ok (and (typep refused 'ssl-verify-error)
                      (integerp (ssl-verify-error-code refused))
                      (plusp (ssl-verify-error-code refused)))
                 "carries the X509 error code")
             (ok (and (typep refused 'ssl-verify-error)
                      (equal (verify-error-string (ssl-verify-error-code refused))
                             (ssl-verify-error-reason refused))))
             (ok (eq t unchecked) ":mode nil checks nothing")))
      (cl+ssl:ssl-ctx-free ctx))))

(deftest memory-bio-round-trip
  (let ((bio (make-memory-bio))
        (in (make-array 8 :element-type '(unsigned-byte 8))))
    (unwind-protect
         (progn
           (ok (eql 0 (bio-pending bio)))
           (ok (not (plusp (bio-read bio in))) "empty: nothing to read")
           (ok (eql 3 (bio-write bio (%bytes "xabcx") :start 1 :end 4)))
           (ok (eql 3 (bio-pending bio)))
           (ok (eql 3 (bio-read bio in :start 2)))
           (ok (equal "abc" (%string (subseq in 2 5))))
           (ok (eql 0 (bio-pending bio))))
      (bio-free bio))))

(deftest memory-bios-carry-a-handshake
  "An SSL* on two memory BIOs: its ciphertext is carried to and from the
   socket here, as a TLS-in-TLS tunnel carries it."
  (let ((ctx (%trusting-context)))
    (unwind-protect
         (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                                               :element-type '(unsigned-byte 8)))
                (port (usocket:get-local-port listener))
                (server-result nil)
                (server (bt2:make-thread
                         (lambda ()
                           (setf server-result
                                 (handler-case
                                     (let ((conn (usocket:socket-accept listener)))
                                       (unwind-protect
                                            (let ((tls (cl+ssl:make-ssl-server-stream
                                                        (usocket:socket-stream conn)
                                                        :certificate (%cert "server.crt")
                                                        :key (%cert "server.key"))))
                                              (unwind-protect (%ping-pong-server tls)
                                                (ignore-errors (close tls))))
                                         (ignore-errors (usocket:socket-close conn))))
                                   (error (e) e)))))))
           (unwind-protect
                (let* ((conn (usocket:socket-connect "127.0.0.1" port
                                                     :element-type '(unsigned-byte 8)))
                       (sock (usocket:socket-stream conn))
                       (ssl (ssl-new ctx))
                       (rbio (make-memory-bio))
                       (wbio (make-memory-bio))
                       (buf (make-array 16384 :element-type '(unsigned-byte 8))))
                  (unwind-protect
                       (labels ((flush ()
                                  (loop for n = (bio-read wbio buf)
                                        while (plusp n)
                                        do (write-sequence buf sock :end n))
                                  (finish-output sock))
                                (fill-in ()
                                  ;; one octet blocks until the peer answers, then the rest.
                                  ;; CCL's LISTEN is true at end of file (#50): stop on EOF too
                                  (let ((first (read-byte sock)))
                                    (setf (aref buf 0) first)
                                    (let ((n (1+ (loop for i from 1 below (length buf)
                                                       for octet = (and (listen sock) (read-byte sock nil nil))
                                                       while octet
                                                       do (setf (aref buf i) octet)
                                                       count t))))
                                      (bio-write rbio buf :end n))))
                                (drive (fn)
                                  (loop
                                    (let ((ret (funcall fn)))
                                      (flush)
                                      (when (plusp ret) (return ret))
                                      (case (ssl-error-name (ssl-get-error ssl ret))
                                        (:want-read (fill-in))
                                        (:want-write nil)
                                        (t (signal-ssl-io-error ssl ret)))))))
                         (ssl-set-bio ssl rbio wbio)
                         (ssl-set-hostname ssl "localhost")
                         (ssl-set-connect-state ssl)
                         (ok (eql 1 (drive (lambda () (ssl-connect ssl)))) "handshake")
                         (ok (eq t (ssl-verify-peer ssl "localhost")))
                         (ok (eql 4 (drive (lambda () (ssl-write ssl (%bytes "ping"))))))
                         (let ((in (make-array 4 :element-type '(unsigned-byte 8))))
                           (ok (eql 4 (drive (lambda () (ssl-read ssl in)))))
                           (ok (equal "pong" (%string in)))))
                    ;; the SSL* owns both BIOs
                    (ssl-free ssl)
                    (ignore-errors (usocket:socket-close conn))))
             (bt2:join-thread server)
             (usocket:socket-close listener)
             (ok (equal "ping" server-result))))
      (cl+ssl:ssl-ctx-free ctx))))

(deftest bio-calls-keep-the-error-queue
  ;; #54: a memory-BIO driver flushes the alert, then asks SSL_get_error.
  ;; BIO-READ / BIO-WRITE must not clear the error queue in between.
  (let ((ctx (%trusting-context)))
    (unwind-protect
         (let ((ssl (ssl-new ctx))
               (rbio (make-memory-bio))
               (wbio (make-memory-bio))
               (buf (make-array 4096 :element-type '(unsigned-byte 8))))
           (unwind-protect
                (flet ((flush ()
                         (loop for n = (bio-read wbio buf)
                               while (plusp n))))
                  (ssl-set-bio ssl rbio wbio)
                  (ssl-set-connect-state ssl)
                  (let ((ret (ssl-connect ssl)))
                    (flush)
                    (ok (eq :want-read (ssl-error-name (ssl-get-error ssl ret)))
                        "ClientHello out, waits for the server"))
                  ;; a plain-HTTP peer answers the ClientHello
                  (bio-write rbio (%bytes (format nil "HTTP/1.1 400 Bad Request~c~c~c~c"
                                                  #\Return #\Newline #\Return #\Newline)))
                  (let ((ret (ssl-connect ssl)))
                    (ok (not (eql 1 ret)) "handshake fails")
                    (flush)
                    (ok (eq :ssl (ssl-error-name (ssl-get-error ssl ret)))
                        "SSL_get_error after the flush: SSL")
                    (let ((e (handler-case (signal-ssl-io-error ssl ret :operation "SSL_connect")
                               (ssl-io-error (e) e))))
                      (ok (eq :ssl (ssl-error-name (ssl-io-error-code e))))
                      (ok (ssl-io-error-queue e) "the queue reaches the condition"))))
             (ssl-free ssl)))
      (cl+ssl:ssl-ctx-free ctx))))

;;; #79: WITH-OPENSSL-CALL, the clear / call / check / signal of each call.
(deftest-parametrize with-openssl-call-signals-on-failure
    ((rule value)
     (:non-null (cffi:null-pointer))
     (:one 0)
     (:non-zero 0)
     (:zero 1))
  (let ((e (handler-case (progn (cl-stack-ssl::with-openssl-call ("Stub_call" :ok rule) value)
                           nil)
             (ssl-io-error (e) e))))
    (ok e (format nil "~s with ~s signals SSL-IO-ERROR" rule value))
    (ok (and e (equal "Stub_call" (ssl-io-error-operation e))) "names the operation")
    (ok (and e (eql +ssl-error-ssl+ (ssl-io-error-code e))))))

(deftest with-openssl-call-returns-the-value
  (ok (eql 1 (cl-stack-ssl::with-openssl-call ("Stub_call") 1)) ":ONE by default")
  (ok (eql 0 (cl-stack-ssl::with-openssl-call ("Stub_call" :ok :zero) 0)))
  (ok (eq :failed (block call
                    (cl-stack-ssl::with-openssl-call
                        ("Stub_call" :fail (lambda (ret) (declare (ignore ret)) (return-from call :failed)))
                      0)))
      "FAIL runs instead of the signal"))

(defun %read-octets (path)
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let ((octets (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence octets in)
      octets)))

(deftest certificate-names-host-p-on-der
  ;; #72: tests/certs/server.der is server.crt as DER (openssl x509 -outform DER):
  ;; DNS:localhost, IP Address:127.0.0.1.
  (let ((der (%read-octets (%cert "server.der"))))
    (ok (certificate-names-host-p der "127.0.0.1") "its IP address")
    (ok (certificate-names-host-p der "localhost") "its DNS name")
    (ok (not (certificate-names-host-p der "127.0.0.2")) "another IP address")
    (ok (not (certificate-names-host-p der "::1")) "an IPv6 address")
    (ok (not (certificate-names-host-p der "other.test")) "another DNS name")
    (ok (certificate-names-host-p (coerce der 'simple-vector) "localhost")
        "any vector of octets")
    (ok (signals (certificate-names-host-p (%bytes "not a certificate") "localhost")
                 'ssl-verify-error)
        "garbage octets")
    (ok (signals (certificate-names-host-p (subseq der 0 100) "localhost")
                 'ssl-verify-error)
        "a truncated certificate")
    (let ((e (handler-case (certificate-names-host-p (%bytes "junk") "localhost")
               (ssl-verify-error (e) e))))
      (ok (and (typep e 'ssl-verify-error)
               (equal "localhost" (ssl-verify-error-hostname e))
               (null (ssl-verify-error-code e)))
          "names the host, no X509 code"))))
