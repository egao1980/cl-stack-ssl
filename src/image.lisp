(in-package #:cl-stack-ssl)

;;; Saved images (uiop:dump-image, sb-ext:save-lisp-and-die).
;;;
;;; Loading this system initializes cl+ssl: the load-time trust-store hook in
;;; system-certs.lisp creates cl+ssl's global SSL_CTX, its SSL_METHOD and the
;;; Lisp BIO method. They are foreign pointers of the loading process. A saved
;;; image keeps them, cl+ssl:ssl-initialized-p is true in the new process, and
;;; the first handshake uses dead memory: a memory fault inside libssl (#23).
;;; The trust-store state (the exported PEM file, the SSL_CERT_FILE /
;;; SSL_CERT_DIR we staged) belongs to the saving process too.
;;;
;;; FORGET-SSL-STATE runs before the image is saved; RESTORE-SSL-STATE runs when
;;; it starts and installs the trust store on a new global SSL_CTX, as loading
;;; the system does. The Lisp reopens the overlay libraries itself, by the
;;; absolute paths cl-stack-ssl/paths opened them with. cl+ssl:reload leaves
;;; them alone (paths.lisp, #38) and only drops cl+ssl's globals.

;;; cl+ssl:reload closes and reopens libssl / libcrypto unless this feature is
;;; set. On macOS the reopen made SBCL bind cl+ssl's functions to the system
;;; LibreSSL that Security.framework loads, and SSL_CTX_new faulted (#38).
;;; cl+ssl has opened its libraries by now (the overlay's, opened by
;;; cl-stack-ssl/paths, or the ones its own search found): keep them open.
(pushnew :cl+ssl-foreign-libs-already-loaded *features*)

(defun forget-ssl-state ()
  "Drop the foreign pointers and trust-store settings of this process: cl+ssl's
global SSL_CTX, SSL_METHOD and Lisp BIO method, the applied store, the exported
PEM file and the staged SSL_CERT_FILE / SSL_CERT_DIR. The next TLS use
initializes cl+ssl from scratch."
  (dolist (name '("*SSL-GLOBAL-CONTEXT*" "*SSL-GLOBAL-METHOD*" "*BIO-LISP-METHOD*"))
    (setf (%cl+ssl-value name) nil))
  (setf *system-cert-store* nil
        *exported-pem-path* nil
        *staged-ssl-cert-file* nil
        *staged-ssl-cert-dir* nil)
  nil)

(defun %openssl-loaded-p ()
  "True when libcrypto and libssl are open in this process (#25): the overlay's
CFFI records when this package opened them, else their symbols resolve. A
symbol alone is not enough with the overlay: CCL reopens every library it saw,
and on macOS the system LibreSSL answers to the same names."
  (if (cl-stack-ssl/paths:overlay-libraries)
      (cl-stack-ssl/paths:overlay-libraries-open-p)
      (and (or (cffi:foreign-symbol-pointer "OpenSSL_version_num")
               (cffi:foreign-symbol-pointer "SSLeay"))
           (cffi:foreign-symbol-pointer "SSL_CTX_new")
           t)))

(defun openssl-library (which)
  "Return the loaded CFFI library name for :SSL or :CRYPTO.
Use the live record, including after a saved image has been restored."
  (let ((name (ecase which (:ssl "LIBSSL") (:crypto "LIBCRYPTO"))))
    (or (loop for lib in (cffi:list-foreign-libraries :loaded-only t)
              for id = (cffi:foreign-library-name lib)
              when (and (symbolp id)
                        (string= name (symbol-name id))
                        (eq (symbol-package id) (find-package :cl+ssl/config)))
                return id)
        (error "No loaded cl+ssl CFFI library for ~S." which))))

(defun openssl-library-pathname (which)
  "The pathname CFFI currently records for :SSL or :CRYPTO."
  (cffi:foreign-library-pathname (openssl-library which)))

(defun restore-ssl-state ()
  "When a saved image starts: forget what the saving process left (in case no
dump hook ran), then install the OS trust store on a new global SSL_CTX unless
*AUTO-SYSTEM-CERT-STORE* is false or CL_STACK_SSL_NO_SYSTEM_CERTS is set, and
the TLS defaults unless *TLS-DEFAULTS* is false or CL_STACK_SSL_NO_TLS_DEFAULTS is set.
Both steps are skipped when libssl / libcrypto are not open (the program closed
them before the dump): ENSURE-SSL installs the trust store once they are. An
error in either step is a warning: SBCL exits on an init-hook error."
  (forget-ssl-state)
  (when (%openssl-loaded-p)
    (dolist (step '(%auto-install-system-cert-store %auto-apply-tls-defaults))
      (handler-case (funcall step)
        (error (c)
          (warn "cl-stack-ssl: ~(~a~) failed when the image started: ~a" step c))))))

#+miser
(defun %reopen-libraries ()
  "When a saved executable starts: open this system's libraries again, the
overlay's first. Miser closes every library of a saved image, and a name
looked up in no library in particular is found in the one opened first:
Security.framework brings in the system LibreSSL (#100). Libraries the
program closed before the save stay closed. One that does not open is a
warning; TLS calls then signal, as their library is closed."
  (dolist (name (append (and (cl-stack-ssl/paths:overlay-libraries-open-p)
                             (cl-stack-ssl/paths:overlay-libraries))
                        (loop for lib in (cffi:list-foreign-libraries :loaded-only t)
                              for name = (cffi:foreign-library-name lib)
                              when (eq (symbol-package name) (find-package '#:cl-stack-ssl))
                                collect name)))
    (handler-case (cffi:load-foreign-library name)
      (error (c)
        (warn "cl-stack-ssl: ~a did not open when the image started: ~a" name c)))))

;;; CCL reopens a saved image's libraries newest first, and a symbol binds to
;;; the first library loaded that has it. Security.framework, opened after
;;; libssl / libcrypto for the trust store, brings in the system LibreSSL, so
;;; the restored image bound cl+ssl to LibreSSL and faulted at start (#50).
;;; REOPEN-OVERLAY-LIBRARIES (#38) covers only the overlay; this covers any
;;; OpenSSL cl+ssl opened (Homebrew, a checkout without lib/), with no
;;; dlclose: Homebrew's OpenSSL 4 crashes the dump when closed.
#+ccl
(defun %openssl-libraries-first ()
  "Move the libssl / libcrypto cl+ssl opened to the front of CCL's list of
open libraries, so a saved image reopens them before anything else."
  (let* ((paths (loop for lib in (cffi:list-foreign-libraries :loaded-only t)
                      for path = (cffi:foreign-library-pathname lib)
                      for file = (and path (file-namestring path))
                      when (and file (or (eql 0 (search "libssl" file))
                                         (eql 0 (search "libcrypto" file))))
                        collect (namestring path)))
         (mine (remove-if-not (lambda (shlib)
                                (member (ccl::shlib.pathname shlib) paths :test #'equal))
                              ccl::*shared-libraries*)))
    (when mine
      (setf ccl::*shared-libraries*
            (append mine (remove-if (lambda (shlib) (member shlib mine))
                                    ccl::*shared-libraries*))))
    nil))

;;; uiop:dump-image saves through save-lisp-and-die on SBCL, so SBCL's own
;;; hooks cover both ways to save; the UIOP hooks serve the other Lisps.
#+sbcl
(progn
  (pushnew 'forget-ssl-state sb-ext:*save-hooks*)
  (pushnew 'restore-ssl-state sb-ext:*init-hooks*))
#-sbcl
(progn
  (uiop:register-image-dump-hook 'forget-ssl-state)
  #+ccl (uiop:register-image-dump-hook 'cl-stack-ssl/paths:reopen-overlay-libraries)
  #+ccl (uiop:register-image-dump-hook '%openssl-libraries-first)
  ;; Before the toplevel, so before the program opens any library
  #+miser (pushnew '%reopen-libraries miser-sys:*init-hooks*)
  (uiop:register-image-restore-hook 'restore-ssl-state nil))
