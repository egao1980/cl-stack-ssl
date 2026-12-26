(in-package #:cl-stack-ssl)

;;; The cl+ssl internals this system uses, in one list (#59). cl+ssl exports
;;; no accessor for them. Each is looked up by name here, never written as a
;;; double-colon symbol in the sources: a cl+ssl that renamed one fails
;;; CHECK-SSL-IO-SURFACE at load with the name, instead of a reader error or,
;;; for a SETF, a new variable that a saved image keeps.

(defparameter *cl+ssl-internals*
  '(("SSL-STREAM-HANDLE" :accessor)          ; the SSL* of a cl+ssl stream
    ("SSL-STREAM-SOCKET" :accessor)          ; the Lisp stream under it
    ("SSL-STREAM" :class)                    ; the class of cl+ssl streams
    ("*SSL-GLOBAL-CONTEXT*" :variable)       ; dropped before an image is saved
    ("*SSL-GLOBAL-METHOD*" :variable)
    ("*BIO-LISP-METHOD*" :variable)
    ("*BIO-SOCKET*" :special)                ; read by the Lisp BIO callbacks (#69)
    ("*BIO-BLOCKP*" :variable)               ; NIL: a Lisp BIO read does not wait
    ("CL+SSL-ERROR" :condition)              ; base of most cl+ssl conditions
    ("HOSTNAME-VERIFICATION-ERROR" :condition))
  "Name and kind (:ACCESSOR, :CLASS, :VARIABLE, :SPECIAL, :CONDITION) of every
cl+ssl internal cl-stack-ssl uses. :SPECIAL is a special variable that may be
unbound outside cl+ssl's own bindings.")

(defun %special-variable-p (symbol)
  "True when SYMBOL is proclaimed special: a LET of it is seen by SYMBOL-VALUE."
  (handler-case (eql 0 (eval `(let ((,symbol 0)) (symbol-value ',symbol))))
    (unbound-variable () nil)))

(defun %cl+ssl-internal-present-p (name kind)
  (let ((sym (find-symbol name "CL+SSL")))
    (and sym
         (ecase kind
           (:accessor (and (fboundp sym) (fboundp `(setf ,sym))))
           (:class (find-class sym nil))
           (:variable (boundp sym))
           (:special (%special-variable-p sym))
           (:condition (let ((class (find-class sym nil)))
                         (and class (subtypep class 'condition))))))))

(defun %missing-cl+ssl-internals ()
  "Descriptions of the entries of *CL+SSL-INTERNALS* this cl+ssl lacks."
  (loop for (name kind) in *cl+ssl-internals*
        unless (%cl+ssl-internal-present-p name kind)
          collect (format nil "cl+ssl internal ~(~a~) ~a" kind name)))

(defun %cl+ssl-symbol (name)
  "The cl+ssl symbol NAME, an entry of *CL+SSL-INTERNALS*."
  (or (find-symbol name "CL+SSL")
      (error "cl-stack-ssl: this cl+ssl has no ~a" name)))

(defun %cl+ssl-value (name)
  "Value of cl+ssl's variable NAME (a string), as bound in this thread."
  (symbol-value (%cl+ssl-symbol name)))

(defun (setf %cl+ssl-value) (value name)
  (setf (symbol-value (%cl+ssl-symbol name)) value))

;;; OpenSSL calls bound to the overlay. On ABCL CFFI's :DEFAULT resolves a
;;; symbol from the JVM process before any library CFFI loaded; macOS Java has
;;; already loaded the system LibreSSL (libcrypto.46), which answers to the
;;; same names as OpenSSL 3 (#65). There the cl+ssl/config library records
;;; hold the overlay files (paths.lisp), so pass them as :LIBRARY. Elsewhere
;;; CFFI's default lookup finds the overlay as before.

(defvar *overlay-foreign-functions* '()
  "OpenSSL bindings in definition order, as (C-NAME . WHICH). WHICH is :CRYPTO
or :SSL for required functions and (library :OPTIONAL) for functions whose
callers check availability at run time.")

(defun %register-overlay-function (c-name which)
  (let ((entry (assoc c-name *overlay-foreign-functions* :test #'string=)))
    (if entry
        (setf (cdr entry) which)
        (setf *overlay-foreign-functions*
              (append *overlay-foreign-functions* (list (cons c-name which))))))
  c-name)

#+abcl
(defun %overlay-library-symbols ()
  "The CFFI names of cl+ssl/config's libcrypto and libssl records, in load
order, on ABCL; NIL elsewhere."
  (remove nil (list (find-symbol "LIBCRYPTO" "CL+SSL/CONFIG")
                    (find-symbol "LIBSSL" "CL+SSL/CONFIG"))))

#+abcl
(defmacro defcfun-overlay (which name-and-options return-type &body args)
  "Bind a required function (:SSL or :CRYPTO) or e.g. (:SSL :OPTIONAL).
Pass the library record so ABCL avoids the JVM's process-global LibreSSL."
  (let ((library (ecase (if (consp which) (first which) which)
                   (:crypto (find-symbol "LIBCRYPTO" "CL+SSL/CONFIG"))
                   (:ssl (find-symbol "LIBSSL" "CL+SSL/CONFIG")))))
    `(progn
       (%register-overlay-function ,(first name-and-options) ',which)
       (cffi:defcfun ,(append name-and-options (list :library library))
           ,return-type ,@args))))

#-abcl
(defmacro defcfun-overlay (which name-and-options return-type &body args)
  "Bind a required function (:SSL or :CRYPTO) or e.g. (:SSL :OPTIONAL)."
  `(progn
     (%register-overlay-function ,(first name-and-options) ',which)
     (cffi:defcfun ,name-and-options ,return-type ,@args)))

#+abcl
(defun %overlay-foreign-symbol-pointer (name)
  "Foreign pointer of OpenSSL function or global NAME in the overlay, or NIL.
On ABCL look in each loaded overlay library record; elsewhere CFFI's default."
  (let ((libs (and (cl-stack-ssl/paths:overlay-libraries)
                   (%overlay-library-symbols))))
    (if libs
        (loop for lib in libs
              for pointer = (and (cffi:foreign-library-loaded-p lib)
                                 (cffi:foreign-symbol-pointer name :library lib))
              when pointer return pointer)
        (cffi:foreign-symbol-pointer name))))

#-abcl
(defun %overlay-foreign-symbol-pointer (name)
  (cffi:foreign-symbol-pointer name))

(defun %missing-overlay-functions ()
  "C names of required functions the loaded OpenSSL lacks."
  (loop for (name . which) in *overlay-foreign-functions*
        unless (or (and (consp which) (equal (rest which) '(:optional)))
                   (%overlay-foreign-symbol-pointer name))
          collect name))

(defun %openssl-ok-p (ok ret)
  "True when RET, the return of an OpenSSL call, is a success by OK: :NON-NULL,
:ONE, :NON-ZERO, :ZERO, or a function of RET."
  (case ok
    (:non-null (not (cffi:null-pointer-p ret)))
    (:one (eql 1 ret))
    (:non-zero (not (eql 0 ret)))
    (:zero (eql 0 ret))
    (t (funcall ok ret))))

(defmacro with-openssl-call ((operation &key (ok :one) fail) &body call)
  "Clear this thread's OpenSSL error queue, run CALL, test its value with OK
(:NON-NULL, :ONE, :NON-ZERO, :ZERO, or a function of the value). On failure
call FAIL, a function, with the value; without FAIL signal SSL-IO-ERROR for
OPERATION, the C name, with the drained queue (#79). → the value."
  (let ((ret (gensym "RET")))
    `(progn
       (%err-clear-error)
       (let ((,ret (progn ,@call)))
         (unless (%openssl-ok-p ,ok ,ret)
           ,(if fail
                `(funcall ,fail ,ret)
                `(%openssl-call-failed ,operation ,ret)))
         ,ret))))

;;; Octets between Lisp and foreign memory (#78): one copy path.

#+abcl
(defun %foreign-view (pointer count)
  "A (simple-array (unsigned-byte 8) (*)) that shares the COUNT octets at the
foreign POINTER: REPLACE between it and another octet vector is one memory copy
(#97). Valid as long as the foreign memory."
  (make-array count :element-type '(unsigned-byte 8)
                    :nio-buffer (java:jcall "getByteBuffer" pointer 0 count)))

(defun %foreign-octets (pointer count)
  "COUNT octets at the foreign POINTER as a fresh (simple-array (unsigned-byte
8) (*))."
  (let ((out (make-array count :element-type '(unsigned-byte 8))))
    #+abcl (replace out (%foreign-view pointer count))
    #-abcl (dotimes (i count out)
             (setf (aref out i) (cffi:mem-aref pointer :uint8 i)))))

(defun %simple-octets (octets)
  "OCTETS, a vector of octets, as a (simple-array (unsigned-byte 8) (*)): itself
when it is one, else a copy."
  (if (typep octets '(simple-array (unsigned-byte 8) (*)))
      octets
      (coerce octets '(simple-array (unsigned-byte 8) (*)))))

(defmacro %with-octets-pointer ((pointer size) octets &body body)
  "Run BODY with POINTER at the data of OCTETS (a non-simple or non-octet
vector is copied into a simple octet vector first) and SIZE its length.
Writes through POINTER land in that vector."
  (let ((v (gensym "OCTETS")))
    `(let* ((,v (%simple-octets ,octets))
            (,size (length ,v)))
       (declare (ignorable ,size))
       (cffi:with-pointer-to-vector-data (,pointer ,v)
         ,@body))))

(defun %call-with-octets-range (function octets start end direction)
  "FUNCTION's value, called with a foreign pointer to OCTETS[START,END) and the
length of that range. DIRECTION :IN: it reads the octets. :OUT: it writes octets
from the pointer on and returns their count, or a value below 1 for none.

ABCL has no pointer to a vector's data: the octets are copied, that range only
and in that direction only. CFFI's WITH-POINTER-TO-VECTOR-DATA copies the whole
vector there and back, octet by octet (#97)."
  (declare (type (simple-array (unsigned-byte 8) (*)) octets)
           (type (member :in :out) direction)
           (ignorable direction))
  (let ((size (- end start)))
    #-abcl
    (cffi:with-pointer-to-vector-data (pointer octets)
      (funcall function (cffi:inc-pointer pointer start) size))
    #+abcl
    (cffi:with-foreign-pointer (pointer (max size 1))
      (when (eq direction :in)
        (replace (%foreign-view pointer size) octets :start2 start :end2 end))
      (let ((count (funcall function pointer size)))
        (when (and (eq direction :out) (plusp count))
          (replace octets (%foreign-view pointer count) :start1 start))
        count))))

(defcfun-overlay :crypto ("ERR_clear_error" %err-clear-error) :void)

#+abcl
(defun %initialize-cl+ssl-detecting-a-stale-fasl ()
  "Initialize cl+ssl. A cl+ssl fasl compiled before cl-stack-ssl 3.5.9.21
stopped setting :cl+ssl-foreign-libs-already-loaded on ABCL has its crypto
functions on CFFI's :DEFAULT, which resolves the JVM's process-global
LibreSSL: initialization fails. Load cl+ssl's ffi.lisp (the file with that
read-time conditional) from source, drop its stale fasl so the next process
compiles it fresh, and try again; on a fresh fasl this is a no-op (#65)."
  (let ((failure (handler-case (progn (cl+ssl:ensure-initialized) nil)
                   (error (e) e))))
    (when failure
      (let* ((source (asdf:system-relative-pathname "cl+ssl" "src/ffi.lisp"))
             (fasl (asdf:compile-file-pathname* source)))
        (load source :verbose nil :print nil)
        (when (probe-file fasl) (delete-file fasl)))
      (cl+ssl:ensure-initialized)))
  t)

#+abcl
(%initialize-cl+ssl-detecting-a-stale-fasl)
