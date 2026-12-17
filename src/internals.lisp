(in-package #:cl-stack-ssl)

;;; The cl+ssl internals this system uses, in one list (#59). cl+ssl exports
;;; no accessor for them. Each is looked up by name here, never written as a
;;; double-colon symbol in the sources: a cl+ssl that renamed one fails
;;; CHECK-SSL-IO-SURFACE at load with the name, instead of a reader error or,
;;; for a SETF, a new variable that a saved image keeps.

(defparameter *cl+ssl-internals*
  '(("SSL-STREAM-HANDLE" :accessor)          ; the SSL* of a cl+ssl stream
    ("*SSL-GLOBAL-CONTEXT*" :variable)       ; dropped before an image is saved
    ("*SSL-GLOBAL-METHOD*" :variable)
    ("*BIO-LISP-METHOD*" :variable)
    ("CL+SSL-ERROR" :condition)              ; base of most cl+ssl conditions
    ("HOSTNAME-VERIFICATION-ERROR" :condition))
  "Name and kind (:ACCESSOR, :VARIABLE, :CONDITION) of every cl+ssl internal
cl-stack-ssl uses.")

(defun %cl+ssl-internal-present-p (name kind)
  (let ((sym (find-symbol name "CL+SSL")))
    (and sym
         (ecase kind
           (:accessor (and (fboundp sym) (fboundp `(setf ,sym))))
           (:variable (boundp sym))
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
