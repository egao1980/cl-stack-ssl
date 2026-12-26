(in-package #:cl-stack-ssl)

;;; SSL I/O surface: the few OpenSSL calls a caller needs to drive an SSL
;;; object itself, for example to put its own lock around every SSL call and
;;; wait for the descriptor outside it (io-socket/tls, io-protocol#14).
;;;
;;; The foreign functions are defined here, against the libssl / libcrypto
;;; that cl+ssl opened (the overlay, see cl-stack-ssl/paths), so callers need
;;; no cl+ssl internal function. One cl+ssl internal is used here: the
;;; SSL-STREAM slot accessor that holds the SSL* of a stream made by
;;; CL+SSL:MAKE-SSL-CLIENT-STREAM or MAKE-SSL-SERVER-STREAM. cl+ssl exports no
;;; accessor for it. CHECK-SSL-IO-SURFACE runs when the system loads
;;; (setup.lisp) and fails with a clear message if it, another entry of
;;; *CL+SSL-INTERNALS* or a function of *OVERLAY-FOREIGN-FUNCTIONS* is missing.

(defmacro define-ssl-error-codes (&rest pairs)
  "Each pair (KEYWORD CODE) is one SSL_ERROR_* code of OpenSSL's ssl.h. Defines
the constant +SSL-ERROR-<KEYWORD>+, SSL-ERROR-NAME (code → keyword) and
SSL-ERROR-CODE-OF (keyword → code) from the one table (#82)."
  (let* ((size (1+ (reduce #'max pairs :key #'second)))
         (names (make-array size :initial-element nil)))
    (loop for (key code) in pairs do (setf (svref names code) key))
    `(progn
       ,@(loop for (key code) in pairs
               collect `(defconstant ,(intern (format nil "+SSL-ERROR-~A+" (symbol-name key)))
                          ,code))
       (defun ssl-error-name (code)
         "SSL_get_error's CODE as a keyword such as :WANT-READ, or NIL if unknown."
         (and (typep code '(integer 0 (,size))) (svref ,names code)))
       (defun ssl-error-code-of (name)
         "The SSL_ERROR_* code of NAME, a keyword of SSL-ERROR-NAME, or NIL."
         (case name
           ,@(loop for (key code) in pairs collect `(,key ,code)))))))

(define-ssl-error-codes
    (:none 0) (:ssl 1) (:want-read 2) (:want-write 3) (:want-x509-lookup 4)
  (:syscall 5) (:zero-return 6) (:want-connect 7) (:want-accept 8))

(defconstant +ssl-mode-enable-partial-write+ 1
  "SSL_MODE_ENABLE_PARTIAL_WRITE: SSL_write may return after part of the buffer.")
(defconstant +ssl-mode-accept-moving-write-buffer+ 2
  "SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: a retried SSL_write may pass another address.")

(defconstant +ssl-ctrl-mode+ 33)

(defcfun-overlay :ssl ("SSL_get_rbio" %ssl-get-rbio) :pointer (ssl :pointer))

(defcfun-overlay :crypto ("BIO_method_type" %bio-method-type) :int (bio :pointer))

(defcfun-overlay :ssl ("SSL_read" %ssl-read) :int (ssl :pointer) (buf :pointer) (num :int))
(defcfun-overlay :ssl ("SSL_write" %ssl-write) :int (ssl :pointer) (buf :pointer) (num :int))
(defcfun-overlay :ssl ("SSL_get_error" %ssl-get-error) :int (ssl :pointer) (ret :int))
(defcfun-overlay :ssl ("SSL_pending" %ssl-pending) :int (ssl :pointer))
(defcfun-overlay :ssl ("SSL_shutdown" %ssl-shutdown) :int (ssl :pointer))
(defcfun-overlay :ssl ("SSL_free" %ssl-free) :void (ssl :pointer))
(defcfun-overlay :ssl ("SSL_ctrl" %ssl-ctrl) :long (ssl :pointer) (cmd :int) (larg :long) (parg :pointer))
(defcfun-overlay :crypto ("ERR_get_error" %err-get-error) :unsigned-long)
(defcfun-overlay :crypto ("ERR_error_string_n" %err-error-string-n) :void
  (e :unsigned-long) (buf :pointer) (len :size))
(defcfun-overlay :ssl ("SSL_get1_peer_certificate" %ssl-get1-peer-certificate) :pointer (ssl :pointer))
(defcfun-overlay :ssl ("SSL_get_verify_result" %ssl-get-verify-result) :long (ssl :pointer))
(defcfun-overlay :crypto ("i2d_X509" %i2d-x509) :int (x509 :pointer) (out :pointer))
(defcfun-overlay :crypto ("X509_free" %x509-free) :void (x509 :pointer))

;;; The SSL-STREAM-HANDLE accessor, an entry of *CL+SSL-INTERNALS*
;;; (internals.lisp), found by name at load.

(defvar *ssl-stream-handle-symbol* nil
  "cl+ssl's SSL-STREAM-HANDLE, the slot accessor holding a cl+ssl stream's SSL*.")

(defun check-ssl-io-surface ()
  "Signal an error naming what is missing unless every cl+ssl internal this
system uses (*CL+SSL-INTERNALS*: the SSL-STREAM-HANDLE accessor, the global
context variables, the condition types) and every required OpenSSL function it binds
(*OVERLAY-FOREIGN-FUNCTIONS*) are present. Runs when cl-stack-ssl loads,
after its last file. → T."
  (let ((missing (append (%missing-cl+ssl-internals)
                         (mapcar (lambda (name) (format nil "foreign function ~a" name))
                                 (%missing-overlay-functions)))))
    (when missing
      (error "cl-stack-ssl: the SSL I/O surface cannot work with this cl+ssl / OpenSSL; missing: ~{~a~^, ~}"
             missing))
    (setf *ssl-stream-handle-symbol* (%cl+ssl-symbol "SSL-STREAM-HANDLE"))
    t))

(defun ssl-stream-handle (ssl-stream)
  "The SSL* (a foreign pointer) of SSL-STREAM, a stream made by
CL+SSL:MAKE-SSL-CLIENT-STREAM or MAKE-SSL-SERVER-STREAM, or NIL once cl+ssl
closed it. SETF it to NIL to take the SSL object over: cl+ssl's CLOSE then
neither shuts it down nor frees it, and freeing it with SSL-FREE is yours."
  (funcall *ssl-stream-handle-symbol* ssl-stream))

(defun (setf ssl-stream-handle) (new ssl-stream)
  (funcall (fdefinition `(setf ,*ssl-stream-handle-symbol*)) new ssl-stream))

;;; Conditions

(deftype cl+ssl-error ()
  "Every condition cl+ssl signals: a failed handshake (ssl-error-ssl,
ssl-error-syscall), a refused chain (CL+SSL:SSL-ERROR-VERIFY), a host name
mismatch, a missing server certificate. cl+ssl exports only some of them; a
HANDLER-CASE clause on this type catches them all (#39). Not the conditions
of this system: (OR TLS-ERROR CL+SSL-ERROR) catches both."
  `(or ,(%cl+ssl-symbol "CL+SSL-ERROR")
       ,(%cl+ssl-symbol "HOSTNAME-VERIFICATION-ERROR")))

(define-condition tls-error (error)
  ((hostname :initarg :hostname :initform nil :reader tls-error-hostname
             :documentation "The server's host name, or NIL.")
   (reason :initarg :reason :initform nil :reader tls-error-reason
           :documentation "Why, a string, or NIL.")
   (cause :initarg :cause :initform nil :reader tls-error-cause
          :documentation "The condition this one stands for (a cl+ssl one), or NIL."))
  (:report (lambda (c s)
             (format s "TLS failed~@[ with ~a~]~@[: ~a~]"
                     (tls-error-hostname c) (tls-error-reason c))))
  (:documentation "Base of the TLS conditions of this system (#60):
TLS-HANDSHAKE-ERROR, SSL-VERIFY-ERROR (certificate or host name refused),
SSL-IO-ERROR. Holds no key material."))

(define-condition ssl-io-error (tls-error)
  ((operation :initarg :operation :initform nil :reader ssl-io-error-operation
              :documentation "The OpenSSL function that failed, a string.")
   (ret :initarg :ret :initform nil :reader ssl-io-error-ret
        :documentation "What that function returned.")
   (code :initarg :code :initform nil :reader ssl-io-error-code
         :documentation "SSL_get_error's code, one of the +SSL-ERROR-…+ constants.")
   (queue :initarg :queue :initform '() :reader ssl-io-error-queue
          :documentation "The OpenSSL error queue of the failing thread, as strings."))
  (:report (lambda (c s)
             (format s "~a failed: return ~a, SSL_get_error ~a~@[ (~a)~]~{~%  ~a~}"
                     (or (ssl-io-error-operation c) "SSL call")
                     (ssl-io-error-ret c)
                     (ssl-io-error-code c)
                     (ssl-error-name (ssl-io-error-code c))
                     (ssl-io-error-queue c))))
  (:documentation "An SSL call made through this surface failed. The error
queue was drained into QUEUE. A TLS-ERROR since 3.5.9.19."))

(defun ssl-error-queue ()
  "Drain this thread's OpenSSL error queue. → its entries as strings, oldest first."
  (cffi:with-foreign-object (buf :char 256)
    (loop for e = (%err-get-error)
          until (zerop e)
          collect (progn (%err-error-string-n e buf 256)
                         (cffi:foreign-string-to-lisp buf)))))

(defun signal-ssl-io-error (ssl ret &key operation (code (ssl-get-error ssl ret)))
  "Signal SSL-IO-ERROR for RET, what OPERATION (a string such as \"SSL_read\")
returned on SSL, with SSL_get_error's CODE, draining the error queue into it."
  (error 'ssl-io-error :operation operation :ret ret :code code
                       :queue (ssl-error-queue)))

(defun %openssl-call-failed (operation ret)
  "Signal SSL-IO-ERROR for OPERATION, a call with no SSL_get_error code, that
returned RET (WITH-OPENSSL-CALL)."
  (error 'ssl-io-error :operation operation :ret ret :code +ssl-error-ssl+
                       :queue (ssl-error-queue)))

;;; SSL calls. None of them locks: OpenSSL allows one thread at a time in an
;;; SSL object, and serializing the calls is the caller's job.

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defun %io (direction fn ssl buffer start end &key (clear-errors t))
  "Call FN on SSL and a pointer to BUFFER[START,END) and its length. DIRECTION
:IN: FN reads the range, :OUT: FN writes it and returns the count.
CLEAR-ERRORS: empty the thread's error queue first, as SSL_get_error needs
for an SSL call; NIL for a BIO call, which must keep the queue an earlier
SSL call left (#54)."
  (declare (type octets buffer))
  (let ((end (or end (length buffer))))
    (assert (<= 0 start end (length buffer)) (start end)
            "~a..~a is not a range of a ~a-octet buffer" start end (length buffer))
    (when clear-errors
      (%err-clear-error))
    (%call-with-octets-range (lambda (pointer size) (funcall fn ssl pointer size))
                             buffer start end direction)))

(defun ssl-read (ssl buffer &key (start 0) end)
  "SSL_read into BUFFER[START,END), an (unsigned-byte 8) simple vector, on SSL
(an SSL*, see SSL-STREAM-HANDLE). → SSL_read's return: a positive count, or
<= 0, which SSL-GET-ERROR explains. Never waits on a non-blocking descriptor."
  (%io :out #'%ssl-read ssl buffer start end))

(defun ssl-write (ssl buffer &key (start 0) end)
  "SSL_write of BUFFER[START,END), an (unsigned-byte 8) simple vector, on SSL.
→ SSL_write's return: a positive count, or <= 0, which SSL-GET-ERROR explains.
With +SSL-MODE-ENABLE-PARTIAL-WRITE+ set the count may be less than asked."
  (%io :in #'%ssl-write ssl buffer start end))

(defun ssl-get-error (ssl ret)
  "SSL_get_error for RET, the return of the last SSL call on SSL in this
thread. → one of the +SSL-ERROR-…+ constants (SSL-ERROR-NAME gives a keyword)."
  (%ssl-get-error ssl ret))

(defun ssl-pending (ssl)
  "SSL_pending: octets of a record already decrypted in SSL that SSL-READ
returns without touching the descriptor."
  (%ssl-pending ssl))

(defun ssl-set-mode (ssl mode)
  "SSL_set_mode: add MODE (+SSL-MODE-…+ constants, LOGIOR'd) to SSL's mode.
→ the new mode."
  (%ssl-ctrl ssl +ssl-ctrl-mode+ mode (cffi:null-pointer)))

(defun ssl-shutdown (ssl)
  "SSL_shutdown: send close_notify (first call) or check for the peer's.
→ 1 when both are done, 0 when ours is sent, < 0 on failure or a wait
(SSL-GET-ERROR). Does not wait on a non-blocking descriptor."
  (%err-clear-error)
  (%ssl-shutdown ssl))

(defun ssl-free (ssl)
  "SSL_free. Only for an SSL object taken over from cl+ssl (SETF SSL-STREAM-HANDLE
to NIL first), and only once."
  (%ssl-free ssl)
  nil)

(defconstant +bio-type-descriptor+ #x0100
  "BIO_TYPE_DESCRIPTOR: the flag of a BIO type over an OS descriptor.")

(defun %lisp-bio-p (ssl)
  "True when SSL reads through a BIO that is not over an OS descriptor:
cl+ssl's Lisp BIO."
  (let ((rbio (%ssl-get-rbio ssl)))
    (and (not (cffi:null-pointer-p rbio))
         (not (logtest +bio-type-descriptor+ (%bio-method-type rbio))))))

(defun call-with-ssl-stream-io (stream function &key (blocking t))
  "Call FUNCTION with the SSL* of STREAM, a stream made by
CL+SSL:MAKE-SSL-CLIENT-STREAM or MAKE-SSL-SERVER-STREAM, so that SSL-READ,
SSL-WRITE, SSL-SHUTDOWN and the other SSL calls on it work for the dynamic
extent of FUNCTION on every Lisp. On cl+ssl's Lisp BIO (ABCL) the socket
stream is bound for the BIO callbacks, and BLOCKING NIL makes a read with no
input return at once (SSL-GET-ERROR :WANT-READ). A descriptor BIO keeps its
descriptor's mode and needs no binding. STREAM of another kind: TYPE-ERROR.
→ the values of FUNCTION."
  (let ((class (%cl+ssl-symbol "SSL-STREAM")))
    (unless (typep stream class)
      (error 'type-error :datum stream :expected-type class)))
  (let ((ssl (ssl-stream-handle stream)))
    (if (and ssl (%lisp-bio-p ssl))
        (progv (list (%cl+ssl-symbol "*BIO-SOCKET*") (%cl+ssl-symbol "*BIO-BLOCKP*"))
            (list (funcall (%cl+ssl-symbol "SSL-STREAM-SOCKET") stream) blocking)
          (funcall function ssl))
        (funcall function ssl))))

(defmacro with-ssl-stream-io ((ssl stream &key (blocking t)) &body body)
  "Run BODY with SSL bound to the SSL* of STREAM, as CALL-WITH-SSL-STREAM-IO.
→ the values of BODY."
  `(call-with-ssl-stream-io ,stream (lambda (,ssl) ,@body) :blocking ,blocking))

;;; Peer certificate: what a server needs to know who connected (mutual TLS).

(defconstant +x509-v-ok+ 0 "X509_V_OK: the verify result of a chain that verified.")

(defun ssl-peer-certificate (ssl)
  "The certificate the peer of SSL sent, as DER octets, or NIL when it sent
none.  Second value: true when OpenSSL verified it (SSL_get_verify_result is
X509_V_OK), so it chains to a trusted CA of the context.  Call it after the
handshake."
  (let ((x509 (%ssl-get1-peer-certificate ssl)))
    (if (cffi:null-pointer-p x509)
        (values nil nil)
        (unwind-protect
             (let ((size (%i2d-x509 x509 (cffi:null-pointer))))
               (when (minusp size)
                 (signal-ssl-io-error ssl size :operation "i2d_X509"
                                               :code +ssl-error-ssl+))
               (let ((der (make-array size :element-type '(unsigned-byte 8))))
                 ;; i2d_X509 writes DER straight into the result vector
                 (%with-octets-pointer (buffer n) der
                   (cffi:with-foreign-object (cursor :pointer)
                     (setf (cffi:mem-ref cursor :pointer) buffer)
                     (%i2d-x509 x509 cursor)))
                 (values der (= +x509-v-ok+ (%ssl-get-verify-result ssl)))))
          (%x509-free x509)))))
