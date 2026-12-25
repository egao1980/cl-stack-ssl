(defpackage #:cl-stack-ssl/tests
  (:use #:cl #:rove #:cl-stack-ssl)
  (:import-from #:rove-fixtures #:deffixture #:yield #:with-fixture))

(in-package #:cl-stack-ssl/tests)

(defmacro %foreign-funcall-overlay (name &rest args)
  "FOREIGN-FUNCALL of the OpenSSL function NAME in the overlay. On ABCL
CFFI's :DEFAULT would resolve the JVM's process-global LibreSSL first (#65)."
  #+abcl `(cffi:foreign-funcall-pointer
           (or (cl-stack-ssl::%overlay-foreign-symbol-pointer ,name)
               (error "Undefined foreign function ~a in the overlay" ,name))
           () ,@args)
  #-abcl `(cffi:foreign-funcall ,name ,@args))
