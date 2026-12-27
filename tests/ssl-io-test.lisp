(in-package #:cl-stack-ssl/tests)

;;; SSL I/O surface (src/ssl-io.lisp, io-protocol#14) on a real loopback TLS
;;; connection: a cl+ssl server stream in a thread, a cl+ssl client stream
;;; here, driven through the exported functions on its SSL*.

(defun %cert (name)
  (namestring (asdf:system-relative-pathname
               "cl-stack-ssl" (format nil "tests/certs/~a" name))))

(defun %bytes (string)
  (map '(simple-array (unsigned-byte 8) (*)) #'char-code string))

(defun %string (octets &optional (end (length octets)))
  (map 'string #'code-char (subseq octets 0 end)))

;;; cl+ssl makes the descriptor non-blocking, so a call may answer WANT_READ /
;;; WANT_WRITE: retry it after a short sleep, as a caller would after waiting
;;; for the descriptor.

(defun %retrying (ssl fn &optional (seconds 10))
  "Call FN until SSL's answer is not a want. → FN's return and the error
keyword (NIL on success), and whether a want was seen."
  (loop with end = (+ (get-internal-real-time)
                      (* seconds internal-time-units-per-second))
        with wanted = nil
        for ret = (funcall fn)
        for err = (unless (plusp ret) (ssl-error-name (ssl-get-error ssl ret)))
        do (if (and (member err '(:want-read :want-write))
                    (< (get-internal-real-time) end))
               (progn (setf wanted t) (sleep 0.01))
               (return (values ret err wanted)))))

(defun %call-with-tls-pair (server-fn client-fn)
  "SERVER-FN gets the server's cl+ssl stream in a thread; CLIENT-FN the client's
here. → CLIENT-FN's value and SERVER-FN's (or the condition it signalled)."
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
            :name "cl-stack-ssl test server")))
    (unwind-protect
         (let* ((conn (usocket:socket-connect "127.0.0.1" port
                                              :element-type '(unsigned-byte 8)))
                (value
                  (unwind-protect
                       (let ((tls (cl+ssl:make-ssl-client-stream
                                   (usocket:socket-stream conn)
                                   :hostname "localhost" :verify nil)))
                         (unwind-protect (funcall client-fn tls)
                           (ignore-errors (close tls))))
                    (ignore-errors (usocket:socket-close conn)))))
           (bt2:join-thread server)
           (values value server-result))
      (usocket:socket-close listener))))

(deftest surface-is-complete
  (ok (eq t (check-ssl-io-surface)))
  (ok (eq :want-read (ssl-error-name +ssl-error-want-read+)))
  (ok (null (ssl-error-name 99))))

(deftest surface-check-names-a-missing-cl+ssl-internal
  "#59: every cl+ssl internal is in one checked list; a missing one is named."
  (let ((e (let ((cl-stack-ssl::*cl+ssl-internals*
                   (append cl-stack-ssl::*cl+ssl-internals*
                           '(("NO-SUCH-INTERNAL" :variable)))))
             (handler-case (progn (check-ssl-io-surface) nil)
               (error (e) e)))))
    (ok e "the check fails")
    (ok (and e (search "NO-SUCH-INTERNAL" (princ-to-string e))) "and names it"))
  (ok (eq t (check-ssl-io-surface)) "the real list is complete"))

;;; #77: DEFCFUN-OVERLAY records each C name; the load check reads that list.
(deftest overlay-function-registry
  (let ((names (mapcar #'car cl-stack-ssl::*overlay-foreign-functions*)))
    (dolist (name '("SSL_read" "SSL_write" "SSL_get_error" "SSL_pending" "SSL_shutdown"
                    "SSL_free" "SSL_ctrl" "ERR_get_error" "ERR_clear_error" "ERR_error_string_n"
                    "SSL_get1_peer_certificate" "SSL_get_verify_result" "i2d_X509" "X509_free"
                    "SSL_new" "SSL_set_fd" "SSL_set_bio" "SSL_set_connect_state" "SSL_connect"
                    "BIO_new" "BIO_s_mem" "BIO_read" "BIO_write" "BIO_ctrl_pending" "BIO_free"
                    "SSL_set_alpn_protos" "SSL_get0_alpn_selected" "X509_verify_cert_error_string"
                    "X509_check_host" "X509_check_ip_asc" "a2i_IPADDRESS" "ASN1_OCTET_STRING_free"
                    "d2i_X509" "SHA256" "SSL_CTX_set_cipher_list"))
      (ok (member name names :test #'string=) name))
    (ok (= (length names) (length (remove-duplicates names :test #'string=))) "each name once")
    (ok (null (cl-stack-ssl::%missing-overlay-functions)) "all present in this OpenSSL")))

(deftest surface-check-names-a-missing-foreign-function
  (let ((e (let ((cl-stack-ssl::*overlay-foreign-functions*
                   (append cl-stack-ssl::*overlay-foreign-functions*
                           '(("NO_such_function" . :ssl)))))
             (handler-case (progn (check-ssl-io-surface) nil)
               (error (e) e)))))
    (ok e "the check fails")
    (ok (and e (search "foreign function NO_such_function" (princ-to-string e))) "and names it")))

(deftest optional-overlay-function
  (let ((cl-stack-ssl::*overlay-foreign-functions*
          (append cl-stack-ssl::*overlay-foreign-functions*
                  '(("NO_such_optional_function" :ssl :optional)))))
    (ok (equal '(:ssl :optional)
               (cdr (assoc "SSL_get0_group_name" cl-stack-ssl::*overlay-foreign-functions*
                           :test #'string=))))
    (ok (check-ssl-io-surface) "a missing optional function does not prevent loading")
    (push '("NO_such_required_function" . :ssl) cl-stack-ssl::*overlay-foreign-functions*)
    (ok (equal '("NO_such_required_function") (cl-stack-ssl::%missing-overlay-functions)))))

(deftest src-names-no-cl+ssl-internal
  "#59: cl+ssl internals are looked up through the checked list, never read as
cl+ssl::name, so a renamed one cannot fail at read time or, for a SETF, make a
new variable."
  (let ((files (uiop:directory-files (asdf:system-relative-pathname "cl-stack-ssl" "src/")
                                     (make-pathname :name :wild :type "lisp"))))
    (ok (>= (length files) 8) "the sources are there")
    (dolist (file files)
      (ok (null (search "cl+ssl::" (uiop:read-file-string file) :test #'char-equal))
          (file-namestring file)))))

(deftest ssl-io-on-a-loopback-connection
  #+(or abcl miser) (skip "cl+ssl uses its Lisp BIO on this Lisp, whose callbacks need cl+ssl's bound stream; ssl-stream-io-on-a-loopback-connection covers the raw SSL I/O surface")
  #-(or abcl miser)
  (multiple-value-bind (client server)
      (%call-with-tls-pair
       ;; server: read "ping", answer "pong", then close (close_notify)
       (lambda (tls)
         (let ((buf (make-array 4 :element-type '(unsigned-byte 8))))
           (read-sequence buf tls)
           (write-sequence (%bytes "pong") tls)
           (force-output tls)
           (%string buf)))
       ;; client: everything through the surface on the SSL*
       (lambda (tls)
         (let ((ssl (ssl-stream-handle tls))
               (buf (make-array 64 :element-type '(unsigned-byte 8)
                                   :initial-element 0))
               (out '()))
           (push (cffi:pointerp ssl) out)
           (let ((mode (ssl-set-mode ssl (logior +ssl-mode-enable-partial-write+
                                                 +ssl-mode-accept-moving-write-buffer+))))
             (push (= 3 (logand mode 3)) out))
           (let ((msg (%bytes "xxpingxx")))
             (push (%retrying ssl (lambda () (ssl-write ssl msg :start 2 :end 6))) out))
           (multiple-value-bind (n err wanted)
               (%retrying ssl (lambda () (ssl-read ssl buf :start 10)))
             (push (if (plusp n) (%string (subseq buf 10 (+ 10 n))) err) out)
             (push wanted out))
           (push (ssl-pending ssl) out)
           ;; the server closes: SSL_read returns <= 0, then ZERO_RETURN
           (multiple-value-bind (ret err) (%retrying ssl (lambda () (ssl-read ssl buf)))
             (push (list ret err) out))
           ;; take the SSL object over and free it ourselves
           (setf (ssl-stream-handle tls) nil)
           (push (null (ssl-stream-handle tls)) out)
           (push (ssl-shutdown ssl) out)
           (ssl-free ssl)
           (nreverse out))))
    (ok (equal "ping" server) (format nil "the server read ~s" server))
    (destructuring-bind (pointerp mode-set wrote read wanted pending eof detached shutdown)
        client
      (ok pointerp "ssl-stream-handle is an SSL*")
      (ok mode-set "ssl-set-mode adds the modes")
      (ok (eql 4 wrote) "ssl-write sends BUFFER[START,END)")
      (ok (equal "pong" read) (format nil "ssl-read got ~s" read))
      ;; cl+ssl makes the descriptor non-blocking on SBCL outside Windows
      (ok (or wanted #-(and sbcl (not win32)) t)
          "the non-blocking SSL_read first answered WANT_READ")
      (ok (eql 0 pending) "nothing left decrypted")
      (ok (and (<= (first eof) 0) (eq :zero-return (second eof)))
          (format nil "close_notify reads as ~s" eof))
      (ok detached "setf ssl-stream-handle detaches the SSL object")
      (ok (integerp shutdown) "ssl-shutdown answers"))))

;;; #82: one table for the SSL_ERROR_* codes, both ways.
(deftest-parametrize ssl-error-codes-map-both-ways
    ((name code constant)
     (:none 0 +ssl-error-none+)
     (:ssl 1 +ssl-error-ssl+)
     (:want-read 2 +ssl-error-want-read+)
     (:want-write 3 +ssl-error-want-write+)
     (:want-x509-lookup 4 +ssl-error-want-x509-lookup+)
     (:syscall 5 +ssl-error-syscall+)
     (:zero-return 6 +ssl-error-zero-return+)
     (:want-connect 7 +ssl-error-want-connect+)
     (:want-accept 8 +ssl-error-want-accept+))
  (ok (eql code constant) (format nil "the constant for ~s is ~a" name code))
  (ok (eq name (ssl-error-name code)) (format nil "ssl-error-name ~a" code))
  (ok (eql code (cl-stack-ssl::ssl-error-code-of name)) (format nil "ssl-error-code-of ~s" name)))

(deftest ssl-error-name-of-an-unknown-code
  (ok (null (ssl-error-name 9)))
  (ok (null (ssl-error-name -1)))
  (ok (null (ssl-error-name :want-read)) "not a code")
  (ok (null (cl-stack-ssl::ssl-error-code-of :no-such-error))))

;;; #78: one copy path between octet vectors and foreign memory.
(deftest-parametrize foreign-octets-round-trip
    ((size)
     (0)
     (1)
     (4096))
  (let ((octets (make-array size :element-type '(unsigned-byte 8))))
    (dotimes (i size) (setf (aref octets i) (mod (* 7 i) 256)))
    (let ((back (cl-stack-ssl::%with-octets-pointer (p n) octets
                  (cl-stack-ssl::%foreign-octets p n))))
      (ok (typep back '(simple-array (unsigned-byte 8) (*))) "a simple octet vector")
      (ok (equalp octets back) (format nil "~a octets survive the trip" size)))))

(deftest foreign-octets-from-a-displaced-vector
  (let* ((base (coerce '(9 8 7 6 5 4) '(vector (unsigned-byte 8))))
         (window (make-array 3 :element-type '(unsigned-byte 8)
                               :displaced-to base :displaced-index-offset 2))
         (back (cl-stack-ssl::%with-octets-pointer (p n) window
                 (cl-stack-ssl::%foreign-octets p n))))
    (ok (equalp #(7 6 5) back) (format nil "the displaced window: ~s" back))))
;;; #69: raw SSL I/O on a cl+ssl stream on every Lisp. ABCL's cl+ssl stream
;;; uses a Lisp BIO whose callbacks read the socket cl+ssl binds only inside
;;; its own stream methods; CALL-WITH-SSL-STREAM-IO binds it for the extent of
;;; FUNCTION (on a descriptor BIO it binds nothing). Same exchange as
;;; ssl-io-on-a-loopback-connection, with no skip.
(deftest ssl-stream-io-on-a-loopback-connection
  (multiple-value-bind (client server)
      (%call-with-tls-pair
       (lambda (tls)
         (let ((buf (make-array 4 :element-type '(unsigned-byte 8))))
           (read-sequence buf tls)
           (write-sequence (%bytes "pong") tls)
           (force-output tls)
           (%string buf)))
       (lambda (tls)
         (let ((buf (make-array 64 :element-type '(unsigned-byte 8)
                                   :initial-element 0)))
           (multiple-value-list
            (call-with-ssl-stream-io
             tls
             (lambda (ssl)
               (let ((out '()))
                 (push (cffi:pointer-eq ssl (ssl-stream-handle tls)) out)
                 (let ((msg (%bytes "xxpingxx")))
                   (push (%retrying ssl (lambda () (ssl-write ssl msg :start 2 :end 6))) out))
                 (let ((n (%retrying ssl (lambda () (ssl-read ssl buf :start 10)))))
                   (push (if (plusp n) (%string (subseq buf 10 (+ 10 n))) n) out))
                 (multiple-value-bind (ret err) (%retrying ssl (lambda () (ssl-read ssl buf)))
                   (push (list ret err) out))
                 (values (nreverse out) :second-value))))))))
    (ok (equal "ping" server) (format nil "the server read ~s" server))
    (destructuring-bind ((same-ssl wrote read eof) second) client
      (ok same-ssl "FUNCTION gets the stream's SSL*")
      (ok (eql 4 wrote) (format nil "ssl-write sent BUFFER[START,END): ~s" wrote))
      (ok (equal "pong" read) (format nil "ssl-read got ~s" read))
      (ok (and (<= (first eof) 0) (eq :zero-return (second eof)))
          (format nil "close_notify reads as ~s" eof))
      (ok (eq :second-value second) "FUNCTION's values are returned"))))

(defun %reading-then-acking (n)
  "Server function: read N octets, answer \"ok\". → the octets read, as a string."
  (lambda (tls)
    (let ((buf (make-array n :element-type '(unsigned-byte 8))))
      (read-sequence buf tls)
      (write-sequence (%bytes "ok") tls)
      (force-output tls)
      (%string buf))))

(defun %await-ack (tls)
  "Client side: read the server's \"ok\" through the cl+ssl stream, so the client
closes only after the server has read (a close with unread octets may reset
the connection first)."
  (let ((ack (make-array 2 :element-type '(unsigned-byte 8))))
    (read-sequence ack tls)
    (%string ack)))

(deftest ssl-stream-io-without-blocking
  "BLOCKING NIL: a read with nothing to read answers WANT_READ at once, on a
Lisp BIO too (cl+ssl's *bio-blockp*), instead of waiting for the peer."
  #-(or abcl (and sbcl (not win32)))
  (skip "BLOCKING applies to a Lisp BIO (ABCL); a descriptor BIO keeps its descriptor's mode, non-blocking only on SBCL outside Windows")
  #+(or abcl (and sbcl (not win32)))
  (multiple-value-bind (client server)
      (%call-with-tls-pair
       (%reading-then-acking 4)
       (lambda (tls)
         (let ((buf (make-array 16 :element-type '(unsigned-byte 8)))
               (start (get-internal-real-time)))
           (prog1
               (call-with-ssl-stream-io
                tls
                (lambda (ssl)
                  (let* ((ret (ssl-read ssl buf))
                         (err (unless (plusp ret) (ssl-error-name (ssl-get-error ssl ret))))
                         (seconds (/ (- (get-internal-real-time) start)
                                     internal-time-units-per-second)))
                    ;; let the server finish: it waits for these four octets
                    (%retrying ssl (lambda () (ssl-write ssl (%bytes "ping"))))
                    (list ret err seconds)))
                :blocking nil)
             (%await-ack tls)))))
    (ok (equal "ping" server) (format nil "the server read ~s" server))
    (destructuring-bind (ret err seconds) client
      (ok (<= ret 0) (format nil "SSL_read returned ~s" ret))
      (ok (eq :want-read err) (format nil "SSL_get_error: ~s" err))
      (ok (< seconds 2) (format nil "answered in ~,2f s, not after a wait" seconds)))))

(deftest with-ssl-stream-io-binds-the-ssl
  "The macro form: (with-ssl-stream-io (ssl stream &key blocking) body...).
Evaluated at run time so this file compiles before the macro exists."
  (multiple-value-bind (client server)
      (%call-with-tls-pair
       (%reading-then-acking 2)
       (lambda (tls)
         (prog1
             (funcall (eval '(lambda (tls)
                              (with-ssl-stream-io (ssl tls :blocking t)
                                (values (%retrying ssl (lambda () (ssl-write ssl (%bytes "hi"))))
                                        (cffi:pointer-eq ssl (ssl-stream-handle tls))))))
                      tls)
           (%await-ack tls))))
    (ok (equal "hi" server) (format nil "the server read ~s" server))
    (ok (eql 2 client) (format nil "ssl-write in the body sent ~s octets" client))))

(defvar *stream-io-sink* nil)

(deftest ssl-stream-io-wants-a-cl+ssl-stream
  (ok (signals (setf *stream-io-sink* (call-with-ssl-stream-io 42 #'identity)) 'type-error)
      "not a stream: TYPE-ERROR")
  (ok (signals (setf *stream-io-sink*
                     (call-with-ssl-stream-io (make-string-input-stream "x") #'identity))
               'type-error)
      "a stream cl+ssl did not make: TYPE-ERROR"))

(deftest ssl-io-error-reports
  (let ((c (make-condition 'ssl-io-error :operation "SSL_read" :ret -1
                                         :code +ssl-error-ssl+
                                         :queue '("error:0A000126:SSL routines::unexpected eof"))))
    (ok (search "SSL_read failed" (princ-to-string c)))
    (ok (search "(SSL)" (princ-to-string c)))
    (ok (eql +ssl-error-ssl+ (ssl-io-error-code c))))
  (ok (null (ssl-error-queue)) "a drained queue is empty"))

(deftest ssl-io-checks-ranges
  (ok (signals (ssl-read (cffi:null-pointer)
                         (make-array 4 :element-type '(unsigned-byte 8))
                         :start 3 :end 9))))

;;; #97: ABCL copies the octets of a call, that range and direction only.
(deftest io-moves-its-range-only
  (let ((bio (make-memory-bio))
        (out (make-array 40000 :element-type '(unsigned-byte 8)))
        (in (make-array 40010 :element-type '(unsigned-byte 8) :initial-element 9)))
    (dotimes (i (length out)) (setf (aref out i) (mod (* i 7) 256)))
    (unwind-protect
         (let ((before (copy-seq out)))
           (ok (eql 39000 (bio-write bio out :start 500 :end 39500)))
           (ok (equalp before out) "a write leaves its buffer alone")
           (ok (eql 39000 (bio-read bio in :start 5)) "asked for more than the BIO holds")
           (ok (null (mismatch in out :start1 5 :end1 39005 :start2 500 :end2 39500))
               "the same octets, those above 127 included")
           (ok (and (every (lambda (o) (= o 9)) (subseq in 0 5))
                    (every (lambda (o) (= o 9)) (subseq in 39005)))
               "the octets outside the count read are untouched")
           (ok (minusp (bio-read bio in)) "an empty BIO asks for a retry")
           (ok (eql 9 (aref in 0)) "and writes nothing"))
      (bio-free bio))))

;;; Peer certificate (http-server-protocol#42): DER and whether it verified.

(deftest peer-certificate-on-a-loopback-connection
  (multiple-value-bind (client server)
      (%call-with-tls-pair
       (lambda (tls)
         (read-byte tls)
         ;; the client sent no certificate
         (prog1 (multiple-value-list (ssl-peer-certificate (ssl-stream-handle tls)))
           ;; answer, so the client does not close first (a reset on Windows)
           (write-byte 2 tls)
           (force-output tls)))
       (lambda (tls)
         (write-byte 1 tls)
         (force-output tls)
         (read-byte tls)
         (multiple-value-list (ssl-peer-certificate (ssl-stream-handle tls)))))
    (destructuring-bind (der verified) client
      (ok (typep der '(simple-array (unsigned-byte 8) (*))) "the server's DER")
      (ok (and (> (length der) 100) (= #x30 (aref der 0))) "a DER SEQUENCE")
      (ok (search (%bytes "localhost") der) "subject CN in it")
      (ng verified "self-signed, not verified against a CA"))
    (ok (equal '(nil nil) server) "no client certificate: NIL, NIL")))

;;; CL+SSL-ERROR (#39): the type of every cl+ssl condition, so a caller can
;;; catch a failed handshake with no cl+ssl:: symbol.

(deftest cl+ssl-error-names-a-failed-handshake
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                                        :element-type '(unsigned-byte 8)))
         (port (usocket:get-local-port listener))
         (server (bt2:make-thread
                  (lambda ()
                    (let ((conn (usocket:socket-accept listener)))
                      (unwind-protect
                           (let ((s (usocket:socket-stream conn)))
                             ;; not TLS: a plain-text answer to the ClientHello
                             (write-sequence (%bytes (format nil "HTTP/1.0 400 Bad~c~c~c~c"
                                                             #\Return #\Newline
                                                             #\Return #\Newline))
                                             s)
                             (finish-output s))
                        (ignore-errors (usocket:socket-close conn))))))))
    (unwind-protect
         (let* ((conn (usocket:socket-connect "127.0.0.1" port
                                              :element-type '(unsigned-byte 8)))
                (failure (unwind-protect
                              (handler-case
                                  (progn (cl+ssl:make-ssl-client-stream
                                          (usocket:socket-stream conn)
                                          :hostname "localhost" :verify nil)
                                    nil)
                                (cl+ssl-error (e) e))
                           (ignore-errors (usocket:socket-close conn)))))
           (bt2:join-thread server)
           (ok (typep failure 'cl+ssl-error) "a non-TLS peer fails the handshake")
           (ok (subtypep 'cl+ssl:ssl-error-verify 'cl+ssl-error))
           (ok (not (subtypep 'ssl-io-error 'cl+ssl-error)) "cl-stack-ssl's own are apart"))
      (usocket:socket-close listener))))
