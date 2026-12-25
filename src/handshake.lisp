(in-package #:cl-stack-ssl)

;;; Client handshake surface (#48): what a caller needs to make and drive its
;;; own client SSL* with no cl+ssl stream. On a socket descriptor
;;; (SSL-SET-FD), or on two memory BIOs whose ciphertext the caller carries
;;; itself, as TLS inside an https proxy tunnel does (SSL-SET-BIO). Reading
;;; and writing are SSL-READ / SSL-WRITE of the SSL I/O surface.
;;;
;;; The foreign functions are defined here, against the libssl / libcrypto
;;; cl+ssl opened, as in ssl-io.lisp. The host name check is OpenSSL's
;;; X509_check_host / X509_check_ip_asc (since 3.5.9.19).

(defparameter *handshake-foreign-functions*
  '("SSL_new" "SSL_set_fd" "SSL_set_bio" "SSL_set_connect_state" "SSL_connect"
    "BIO_new" "BIO_s_mem" "BIO_read" "BIO_write" "BIO_ctrl_pending" "BIO_free"
    "SSL_set_alpn_protos" "SSL_get0_alpn_selected" "X509_verify_cert_error_string"
    "X509_check_host" "X509_check_ip_asc" "a2i_IPADDRESS" "ASN1_OCTET_STRING_free"
    "d2i_X509")
  "OpenSSL functions the client handshake surface calls.")

(defcfun-overlay :ssl ("SSL_new" %ssl-new) :pointer (ctx :pointer))
(defcfun-overlay :ssl ("SSL_set_fd" %ssl-set-fd) :int (ssl :pointer) (fd :int))
(defcfun-overlay :ssl ("SSL_set_bio" %ssl-set-bio) :void (ssl :pointer) (rbio :pointer) (wbio :pointer))
(defcfun-overlay :ssl ("SSL_set_connect_state" %ssl-set-connect-state) :void (ssl :pointer))
(defcfun-overlay :ssl ("SSL_connect" %ssl-connect) :int (ssl :pointer))
(defcfun-overlay :crypto ("BIO_new" %bio-new) :pointer (method :pointer))
(defcfun-overlay :crypto ("BIO_s_mem" %bio-s-mem) :pointer)
(defcfun-overlay :crypto ("BIO_read" %bio-read) :int (bio :pointer) (buf :pointer) (len :int))
(defcfun-overlay :crypto ("BIO_write" %bio-write) :int (bio :pointer) (buf :pointer) (len :int))
(defcfun-overlay :crypto ("BIO_ctrl_pending" %bio-ctrl-pending) :size (bio :pointer))
(defcfun-overlay :crypto ("BIO_free" %bio-free) :int (bio :pointer))
(defcfun-overlay :ssl ("SSL_set_alpn_protos" %ssl-set-alpn-protos) :int
  (ssl :pointer) (protos :pointer) (len :unsigned-int))
(defcfun-overlay :ssl ("SSL_get0_alpn_selected" %ssl-get0-alpn-selected) :void
  (ssl :pointer) (data :pointer) (len :pointer))
(defcfun-overlay :crypto ("X509_verify_cert_error_string" %x509-verify-cert-error-string) :string
  (code :long))

(defcfun-overlay :crypto ("X509_check_host" %x509-check-host) :int
  (x509 :pointer) (name :pointer) (namelen :size) (flags :unsigned-int) (peername :pointer))

(defcfun-overlay :crypto ("X509_check_ip_asc" %x509-check-ip-asc) :int
  (x509 :pointer) (address :string) (flags :unsigned-int))

(defcfun-overlay :crypto ("a2i_IPADDRESS" %a2i-ipaddress) :pointer (text :string))

(defcfun-overlay :crypto ("ASN1_OCTET_STRING_free" %asn1-octet-string-free) :void (octets :pointer))

(defcfun-overlay :crypto ("d2i_X509" %d2i-x509) :pointer
  (out :pointer) (in :pointer) (len :long))

(let ((missing (remove-if-not (lambda (name) (not (%overlay-foreign-symbol-pointer name)))
                              *handshake-foreign-functions*)))
  (when missing
    (error "cl-stack-ssl: the client handshake surface cannot work with this OpenSSL; missing: ~{foreign function ~a~^, ~}"
           missing)))

(defun %failed (operation &optional (ret 0))
  "Signal SSL-IO-ERROR for OPERATION, a call with no SSL_get_error code."
  (error 'ssl-io-error :operation operation :ret ret :code +ssl-error-ssl+
                       :queue (ssl-error-queue)))

;;; The SSL object

(defun ssl-new (context)
  "SSL_new: a new SSL* on CONTEXT, an SSL_CTX (CURRENT-GLOBAL-CONTEXT, or one
from CL+SSL:MAKE-CONTEXT). SSL-FREE frees it. Signals SSL-IO-ERROR when
OpenSSL makes none."
  (%err-clear-error)
  (let ((ssl (%ssl-new context)))
    (when (cffi:null-pointer-p ssl)
      (%failed "SSL_new"))
    ssl))

(defun ssl-set-fd (ssl fd)
  "SSL_set_fd: SSL reads and writes the socket descriptor FD (an integer)
through a socket BIO. FD keeps its blocking mode: on a non-blocking one the
SSL calls answer WANT_READ / WANT_WRITE. The descriptor stays the caller's:
SSL-FREE does not close it. → T."
  (%err-clear-error)
  (when (zerop (%ssl-set-fd ssl fd))
    (%failed "SSL_set_fd"))
  t)

(defun ssl-set-bio (ssl rbio wbio)
  "SSL_set_bio: SSL reads ciphertext from RBIO and writes it to WBIO, two BIOs
from MAKE-MEMORY-BIO. SSL owns them from now on: SSL-FREE frees them."
  (%ssl-set-bio ssl rbio wbio)
  nil)

(defun ssl-set-connect-state (ssl)
  "SSL_set_connect_state: SSL is a client; SSL-CONNECT runs its handshake."
  (%ssl-set-connect-state ssl)
  nil)

(defun ssl-connect (ssl)
  "SSL_connect: run the client handshake on SSL, or the next part of it.
→ 1 when it is done, else <= 0, which SSL-GET-ERROR explains: WANT_READ /
WANT_WRITE on a non-blocking descriptor or an empty memory BIO, SSL when the
handshake failed (SSL-VERIFY-RESULT tells a refused certificate). The
thread's error queue is cleared first, as SSL_get_error needs."
  (%err-clear-error)
  (%ssl-connect ssl))

;;; ClientHello: server name and ALPN

(defconstant +ssl-ctrl-set-tlsext-hostname+ 55)
(defconstant +tlsext-nametype-host-name+ 0)

(defun ssl-set-hostname (ssl hostname)
  "Send HOSTNAME, a string, as the server name (SNI) in SSL's ClientHello. → T."
  (%err-clear-error)
  (cffi:with-foreign-string (name hostname)
    (when (zerop (%ssl-ctrl ssl +ssl-ctrl-set-tlsext-hostname+
                            +tlsext-nametype-host-name+ name))
      (%failed "SSL_set_tlsext_host_name")))
  t)

(defun %alpn-wire (protocols)
  "PROTOCOLS in ALPN wire format: each name's length octet, then its octets."
  (let ((wire (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (dolist (p protocols wire)
      (check-type p string)
      (unless (and (<= 1 (length p) 255) (every (lambda (c) (< 0 (char-code c) 128)) p))
        (error "ALPN protocol name ~s: 1 to 255 ASCII characters" p))
      (vector-push-extend (length p) wire)
      (loop for c across p do (vector-push-extend (char-code c) wire)))))

(defun ssl-set-alpn-protocols (ssl protocols)
  "Offer PROTOCOLS, a list of strings such as (\"h2\" \"http/1.1\"), most
wanted first, by ALPN (RFC 7301) in SSL's ClientHello. NIL offers none. → T."
  (let* ((wire (%alpn-wire protocols))
         (n (length wire)))
    (when (plusp n)
      (cffi:with-foreign-object (buf :unsigned-char n)
        (dotimes (i n)
          (setf (cffi:mem-aref buf :unsigned-char i) (aref wire i)))
        ;; 0 is success here, unlike most of libssl
        (unless (zerop (%ssl-set-alpn-protos ssl buf n))
          (%failed "SSL_set_alpn_protos")))))
  t)

(defun ssl-selected-alpn-protocol (ssl)
  "The ALPN protocol the server selected for SSL, a string, or NIL when it
selected none. Call it after the handshake."
  (cffi:with-foreign-objects ((data :pointer) (len :unsigned-int))
    (%ssl-get0-alpn-selected ssl data len)
    (let ((n (cffi:mem-ref len :unsigned-int))
          (p (cffi:mem-ref data :pointer)))
      (unless (or (zerop n) (cffi:null-pointer-p p))
        (let ((name (make-string n)))
          (dotimes (i n name)
            (setf (char name i) (code-char (cffi:mem-aref p :unsigned-char i)))))))))

;;; Memory BIOs

(defun make-memory-bio ()
  "A new, empty memory BIO (BIO_s_mem). Reading an empty one asks to retry,
so an SSL call on it answers WANT_READ, not end of file. SSL-SET-BIO takes it
over; one that never went to an SSL* is freed with BIO-FREE."
  (%err-clear-error)
  (let ((bio (%bio-new (%bio-s-mem))))
    (when (cffi:null-pointer-p bio)
      (%failed "BIO_new"))
    bio))

(defun bio-free (bio)
  "BIO_free, for a BIO no SSL* owns."
  (%bio-free bio)
  nil)

(defun bio-read (bio buffer &key (start 0) end)
  "BIO_read into BUFFER[START,END), an (unsigned-byte 8) simple vector.
→ the count read, or <= 0 when BIO holds nothing. Leaves the thread's error
queue alone, so SSL-GET-ERROR after a flush still sees why SSL-CONNECT failed."
  (%io #'%bio-read bio buffer start end :clear-errors nil))

(defun bio-write (bio buffer &key (start 0) end)
  "BIO_write of BUFFER[START,END), an (unsigned-byte 8) simple vector. A
memory BIO takes all of it. → the count written. Leaves the thread's error
queue alone, as BIO-READ does."
  (%io #'%bio-write bio buffer start end :clear-errors nil))

(defun bio-pending (bio)
  "BIO_ctrl_pending: the octets BIO holds for reading."
  (%bio-ctrl-pending bio))

;;; Checking the server

(define-condition ssl-verify-error (tls-error)
  ((hostname :initarg :hostname :initform nil :reader ssl-verify-error-hostname
             :documentation "The host name checked, or NIL.")
   (code :initarg :code :initform nil :reader ssl-verify-error-code
         :documentation "SSL_get_verify_result's X509 error code, or NIL when
the chain verified and the certificate is missing or names another host.")
   (reason :initarg :reason :initform nil :reader ssl-verify-error-reason
           :documentation "Why, a string."))
  (:report (lambda (c s)
             (format s "TLS peer verification failed~@[ for ~a~]: ~a~@[ (X509 error ~d)~]"
                     (ssl-verify-error-hostname c)
                     (ssl-verify-error-reason c)
                     (ssl-verify-error-code c))))
  (:documentation "The server's certificate was refused: no certificate, a
chain that does not verify (CODE), or a certificate for another host. A
TLS-ERROR since 3.5.9.19, so TLS-ERROR-HOSTNAME and TLS-ERROR-REASON read it too."))

(defun ssl-verify-result (ssl)
  "SSL_get_verify_result: 0 (X509_V_OK) when the server's chain verified, or
while nothing was checked yet; else an X509_V_ERR_… code. A context with
SSL_VERIFY_PEER fails the handshake itself on a nonzero code."
  (%ssl-get-verify-result ssl))

(defun verify-error-string (code)
  "X509_verify_cert_error_string: CODE from SSL-VERIFY-RESULT in words."
  (%x509-verify-cert-error-string code))

(defconstant +x509-check-flag-no-partial-wildcards+ 4)

(defun %ip-address-text (hostname)
  "HOSTNAME, without IPv6 brackets, when it is an IP address literal
(OpenSSL's a2i_IPADDRESS reads it), else NIL."
  (let* ((n (length hostname))
         (text (if (and (> n 2) (char= #\[ (char hostname 0))
                        (char= #\] (char hostname (1- n))))
                   (subseq hostname 1 (1- n))
                   hostname))
         (ip (%a2i-ipaddress text)))
    (%err-clear-error)
    (unless (cffi:null-pointer-p ip)
      (%asn1-octet-string-free ip)
      text)))

(defun %certificate-names-host-p (x509 hostname)
  "True when the certificate X509 names HOSTNAME. An IP address literal must be
one of its IP address entries (X509_check_ip_asc); a DNS name one of its DNS
names, or its subject CN when it has none (X509_check_host: RFC 6125, a
wildcard only as a whole leftmost label)."
  (prog1 (let ((ip (%ip-address-text hostname)))
           (if ip
               (= 1 (%x509-check-ip-asc x509 ip 0))
               (cffi:with-foreign-string ((name size) hostname :encoding :utf-8)
                 (= 1 (%x509-check-host x509 name (1- size)
                                        +x509-check-flag-no-partial-wildcards+
                                        (cffi:null-pointer))))))
    (%err-clear-error)))

(defun certificate-names-host-p (der host)
  "True when the certificate DER, a vector of octets, names HOST: an IP
address literal by an IP address entry (X509_check_ip_asc), a DNS name by
X509_check_host (RFC 6125, no partial wildcards), the check SSL-VERIFY-PEER
makes. Only the names are checked: not the chain, not the validity dates.
For a caller that holds the peer's DER octets and no SSL*, such as a
:TLS-PEER-CHECK. Signals SSL-VERIFY-ERROR when d2i_X509 does not read all of
DER as one certificate."
  (check-type der vector)
  (check-type host string)
  (let* ((size (length der))
         (x509 (cffi:with-foreign-object (buffer :unsigned-char (max size 1))
                 (dotimes (i size)
                   (setf (cffi:mem-aref buffer :unsigned-char i) (aref der i)))
                 (cffi:with-foreign-object (cursor :pointer)
                   (setf (cffi:mem-ref cursor :pointer) buffer)
                   (%err-clear-error)
                   (let ((x509 (%d2i-x509 (cffi:null-pointer) cursor size)))
                     (%err-clear-error)
                     (cond ((cffi:null-pointer-p x509) nil)
                           ((/= size (- (cffi:pointer-address (cffi:mem-ref cursor :pointer))
                                        (cffi:pointer-address buffer)))
                            ;; octets left over after the certificate
                            (%x509-free x509)
                            nil)
                           (t x509)))))))
    (unless x509
      (error 'ssl-verify-error
             :hostname host
             :reason "the octets are not one DER certificate (d2i_X509)"))
    (unwind-protect (%certificate-names-host-p x509 host)
      (%x509-free x509))))

(defun ssl-verify-peer (ssl hostname &key (mode :required))
  "Check the server of SSL after its handshake. MODE :REQUIRED needs a
certificate, :OPTIONAL accepts none, :CHAIN needs a certificate and checks its
chain only (HOSTNAME is ignored), NIL checks nothing. Then SSL-VERIFY-RESULT
must be X509_V_OK and, given HOSTNAME and MODE :REQUIRED or :OPTIONAL, the
certificate must name it: an IP address literal by an IP address entry, a DNS
name by OpenSSL's X509_check_host (RFC 6125; since 3.5.9.19, before: cl+ssl's
VERIFY-HOSTNAME, which also read the CN of a certificate with DNS names and let
a wildcard match an IP address).

:CHAIN (since 3.5.9.20, like libmysqlclient VERIFY_CA or libpq verify-ca)
trusts every certificate the trusted CAs issued, whatever host it names: use
it only with a private CA that signs the one service you connect to, never
with the OS trust store's public CAs. → T, or signals SSL-VERIFY-ERROR."
  (check-type mode (member nil :required :optional :chain))
  (when mode
    (let ((x509 (%ssl-get1-peer-certificate ssl)))
      (unwind-protect
           (progn
             (when (and (member mode '(:required :chain)) (cffi:null-pointer-p x509))
               (error 'ssl-verify-error :hostname hostname
                                        :reason "the server presented no certificate"))
             (let ((code (%ssl-get-verify-result ssl)))
               (unless (eql code +x509-v-ok+)
                 (error 'ssl-verify-error :hostname hostname :code code
                                          :reason (verify-error-string code))))
             (when (and hostname (not (eq mode :chain)) (not (cffi:null-pointer-p x509))
                        (not (%certificate-names-host-p x509 hostname)))
               (error 'ssl-verify-error
                      :hostname hostname
                      :reason (format nil "the certificate does not name ~a" hostname))))
        (unless (cffi:null-pointer-p x509)
          (%x509-free x509)))))
  t)
