(in-package #:cl-stack-ssl/tests)

;;; cl+ssl:reload (#38). It used to close and reopen libssl. On macOS the
;;; system LibreSSL (loaded by Security.framework for the trust store) then
;;; came first in SBCL's re-link, cl+ssl's libssl functions bound to it and
;;; SSL_CTX_new faulted. The bundled OpenSSL must stay bound after a reload.

(defun %openssl-version-string ()
  (%foreign-funcall-overlay "OpenSSL_version" :int 0 :string))

(defun %expected-version-p (string before)
  "STRING is BEFORE, the OpenSSL this process loaded, and the overlay's release
when the overlay is in use (a checkout without built libraries uses the
system's)."
  (and (equal string before)
       (or (null (cl-stack-ssl/paths:overlay-libraries))
           (eql 0 (search (format nil "OpenSSL ~a " +openssl-version+) string)))))

(deftest reload-keeps-the-bundled-openssl
  (let ((before (%openssl-version-string)))
    (unwind-protect
         (progn
           (cl+ssl:reload)
           (cl+ssl:reload)
           (ok (%expected-version-p (%openssl-version-string) before)
               (format nil "libcrypto after reload: ~a (before: ~a)" (%openssl-version-string) before))
           (let ((client (%call-with-tls-pair #'%negotiated #'%negotiated)))
             (ok (equal "TLSv1.3" (getf client :version))
                 (format nil "a handshake after reload: ~s" client))
             (ok (equal "X25519MLKEM768" (getf client :group))
                 "OpenSSL 3.5's hybrid key share: libssl is OpenSSL, not LibreSSL")))
      (restore-ssl-state))))

;;; #74: on ABCL dexador loads cl+ssl before cl-stack-ssl, and cl+ssl's own
;;; search opens the JVM's system LibreSSL on macOS. Pinning the libraries
;;; then still moves cl+ssl to the overlay.
(deftest pin-after-cl+ssl-moves-it-to-the-overlay
  #-abcl (skip "ABCL only: elsewhere a late pin warns and keeps cl+ssl's libraries (#38)")
  #+abcl
  (let ((ssl (cl-stack-ssl/paths:overlay-library-files)))
    (if (null ssl)
        (skip "no overlay in this checkout")
        (unwind-protect
             (let ((system "/usr/lib/libssl.48.dylib"))
               (when (uiop:os-macosx-p)
                 ;; Where cl+ssl's own search lands under the JVM on macOS (the file is in
                 ;; the dyld shared cache, not on disk).
                 (eval `(cl+ssl/config:define-libcrypto-path "/usr/lib/libcrypto.46.dylib"))
                 (eval `(cl+ssl/config:define-libssl-path ,system))
                 (let ((*features* (remove :cl+ssl-foreign-libs-already-loaded *features*)))
                   (cl+ssl:reload))
                 (ok (equal system (namestring (openssl-library-pathname :ssl)))
                     "the setup put cl+ssl on the system LibreSSL"))
               (ok (equal (namestring ssl)
                          (namestring (cl-stack-ssl/paths:pin-cl+ssl-libraries)))
                   "the pin returns the overlay's libssl")
               (ok (equal (namestring ssl) (namestring (openssl-library-pathname :ssl)))
                   (format nil "cl+ssl's libssl after the pin: ~a" (openssl-library-pathname :ssl)))
               (ok (check-ssl-io-surface) "the SSL I/O surface check passes")
               (ok (%expected-version-p (%openssl-version-string) (%openssl-version-string))
                   (format nil "libcrypto: ~a" (%openssl-version-string))))
          (restore-ssl-state)))))

;;; The saved image calls cl+ssl:reload when it starts, as cl+ssl's manual
;;; says to.

(defun %reload-in-saved-image-script (exe)
  "Child script: load cl-stack-ssl, save EXE whose entry point calls
cl+ssl:reload, makes an SSL object and prints the OpenSSL version."
  (let ((registry (with-standard-io-syntax
                      (prin1-to-string
                       `(:source-registry
                         ,@(mapcar (lambda (d) (list :directory d)) (%loaded-system-directories))
                         :ignore-inherited-configuration)))))
    (format nil "(require :asdf)
(asdf:initialize-source-registry '~a)
(let ((*standard-output* *error-output*))
  (asdf:load-system \"cl-stack-ssl\"))
(defun probe-main ()
  (format t \"~~a~~%\"
          (handler-case
              (progn
                (cl+ssl:reload)
                (cl+ssl:ensure-initialized)
                (cl-stack-ssl:ssl-free
                 (cl-stack-ssl:ssl-new (cl-stack-ssl:current-global-context)))
                (cffi:foreign-funcall \"OpenSSL_version\" :int 0 :string))
            (error (e) (format nil \"error: ~~a\" e))))
  (finish-output)
  (uiop:quit 0))
(setf uiop:*image-entry-point* 'probe-main)
(uiop:dump-image ~s :executable t)
"
            registry (uiop:native-namestring exe))))

(deftest reload-in-a-saved-image
  #-(or sbcl ccl) (skip "the saved-image test starts its child with SBCL or CCL")
  #+(or sbcl ccl)
  (multiple-value-bind (saved log run run-err) (%run-saved-image #'%reload-in-saved-image-script)
    (ok saved (format nil "the child saved an executable (~a)" log))
    (when saved
      (ok (%expected-version-p run (%openssl-version-string))
          (format nil "reload in the saved image keeps the OpenSSL it loaded: ~a~a" run run-err)))))
