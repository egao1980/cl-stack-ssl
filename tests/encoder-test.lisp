(in-package #:cl-stack-ssl/tests)

;;; #36: the bundled OpenSSL encodes keys with OSSL_ENCODER. The context keeps
;;; the output type and structure pointers without copying them, so a CFFI
;;; :string argument (freed when the call returns) leaves it matching garbage,
;;; and OSSL_ENCODER_to_bio then fails with an empty error queue, as it does for
;;; any structure no encoder knows ("pkcs8"; the PKCS#8 name is "PrivateKeyInfo").

(defconstant +select-all+ #x87 "OSSL_KEYMGMT_SELECT_ALL")

(defun %keygen (type)
  (%foreign-funcall-overlay "EVP_PKEY_Q_keygen" :pointer (cffi:null-pointer)
                                                :pointer (cffi:null-pointer) :string type :pointer))

(defun %encode (pkey output-type structure)
  "OSSL_ENCODER_to_bio of PKEY. → its return, the bytes written, the error
queue's first code. The context keeps the OUTPUT-TYPE and STRUCTURE pointers
(it does not copy them): the C strings live until the context is freed."
  (%foreign-funcall-overlay "ERR_clear_error" :void)
  (cffi:with-foreign-strings ((type output-type) (struct structure))
    (let ((ctx (%foreign-funcall-overlay "OSSL_ENCODER_CTX_new_for_pkey"
                                         :pointer pkey :int +select-all+
                                         :pointer type :pointer struct
                                         :pointer (cffi:null-pointer) :pointer))
          (bio (%foreign-funcall-overlay "BIO_new" :pointer
                                         (%foreign-funcall-overlay "BIO_s_mem" :pointer)
                                         :pointer)))
      (unwind-protect
           (values (%foreign-funcall-overlay "OSSL_ENCODER_to_bio" :pointer ctx :pointer bio :int)
                   ;; BIO_CTRL_PENDING
                   (%foreign-funcall-overlay "BIO_ctrl" :pointer bio :int 10 :long 0
                                                        :pointer (cffi:null-pointer) :long)
                   (%foreign-funcall-overlay "ERR_peek_error" :unsigned-long))
        (%foreign-funcall-overlay "OSSL_ENCODER_CTX_free" :pointer ctx :void)
        (%foreign-funcall-overlay "BIO_free" :pointer bio :int)))))

(defun %call-with-key (type fn)
  (let ((pkey (%keygen type)))
    (assert (not (cffi:null-pointer-p pkey)) () "no ~a key" type)
    (unwind-protect (funcall fn pkey)
      (%foreign-funcall-overlay "EVP_PKEY_free" :pointer pkey :void))))

(deftest-parametrize encoder-writes-pkcs8
    ((type output-type)
     ("ED25519" "DER") ("ED25519" "PEM") ("ML-DSA-65" "DER") ("ML-KEM-768" "PEM"))
  (if (and (member type '("ML-DSA-65" "ML-KEM-768") :test #'string=)
           (not (%openssl-at-least-p #x30500000)))
      (rove:skip (format nil "~A requires OpenSSL 3.5 or later" type))
      (%call-with-key type
                      (lambda (pkey)
                        (multiple-value-bind (ret bytes) (%encode pkey output-type "PrivateKeyInfo")
                          (ok (= 1 ret))
                          (ok (plusp bytes)))))))

(deftest encoder-unknown-structure-fails-silently
  (%call-with-key "ED25519"
                  (lambda (pkey)
                    (multiple-value-bind (ret bytes err) (%encode pkey "PEM" "pkcs8")
                      (ok (= 0 ret))
                      (ok (= 0 bytes))
                      (ok (= 0 err))))))
