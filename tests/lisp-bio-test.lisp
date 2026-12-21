(in-package #:cl-stack-ssl/tests)

;;; A Lisp stream under cl+ssl (Lisp BIO) that fails: cl+ssl puts the Lisp
;;; error on OpenSSL's error queue with ERR_set_error(lib, reason, "%s", msg),
;;; a variadic call. CFFI before 0.24.1.86 passed the variadic msg in a
;;; register on CCL darwin-arm64 and the process died in OPENSSL_strnlen
;;; (cl-stack-systems#104).

(defclass %broken-io (trivial-gray-streams:fundamental-binary-input-stream
                      trivial-gray-streams:fundamental-binary-output-stream)
  ()
  (:documentation "A binary stream whose peer is gone: every read and write fails."))

(defmethod stream-element-type ((s %broken-io)) '(unsigned-byte 8))
(defmethod trivial-gray-streams:stream-read-byte ((s %broken-io))
  (error "peer gone (read)"))
(defmethod trivial-gray-streams:stream-read-sequence ((s %broken-io) seq start end &key)
  (declare (ignore seq start end))
  (error "peer gone (read)"))
(defmethod trivial-gray-streams:stream-write-byte ((s %broken-io) byte)
  (declare (ignore byte))
  (error "peer gone (write)"))
(defmethod trivial-gray-streams:stream-write-sequence ((s %broken-io) seq start end &key)
  (declare (ignore seq start end))
  (error "peer gone (write)"))
(defmethod trivial-gray-streams:stream-force-output ((s %broken-io)) nil)
(defmethod trivial-gray-streams:stream-finish-output ((s %broken-io)) nil)

(deftest lisp-bio-error-reaches-openssl-error-queue
  #+abcl (skip "cffi-abcl's variadic foreign-funcall corrupts ERR_set_error's %s argument")
  #-abcl
  (testing "a failing Lisp stream under a client handshake: an error that names the Lisp error"
    (let ((text (handler-case
                    (progn (cl+ssl:make-ssl-client-stream (make-instance '%broken-io)
                                                          :verify nil
                                                          :unwrap-stream-p nil)
                      nil)
                  (error (e) (princ-to-string e)))))
      (ok (stringp text) "the handshake signals an error")
      (ok (and text (search "in the Lisp BIO: peer gone (write)" text))
          "ERR_set_error's variadic message is on the error queue"))))
