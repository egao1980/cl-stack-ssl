(in-package #:cl-stack-ssl/tests)

(deftest loaded-openssl-libraries
  (dolist (which '(:crypto :ssl))
    (let* ((library (openssl-library which))
           (path (openssl-library-pathname which)))
      (ok (and (symbolp library) (cffi:foreign-library-loaded-p library)))
      (ok (and (pathnamep path) (equal path (cffi:foreign-library-pathname library))))
      (ok (cffi:foreign-symbol-pointer
           (ecase which (:crypto "EVP_sha256") (:ssl "SSL_CTX_new"))
           :library library))
      (when (cl-stack-ssl/paths:overlay-libraries)
        (ok (member library (cl-stack-ssl/paths:overlay-libraries))))))
  (ok (signals (openssl-library :unknown))))

;;; Saved images (src/image.lisp, #23): no foreign pointer of the saving
;;; process survives into the image.

(defun %usable-global-ctx-p ()
  "An SSL object can be made on cl+ssl's global SSL_CTX."
  (cl+ssl:ensure-initialized)
  (handler-case (progn (ssl-free (ssl-new (current-global-context))) t)
    (ssl-io-error () nil)))

(deftest forget-ssl-state-drops-the-pointers
  (cl+ssl:ensure-initialized)
  (forget-ssl-state)
  (ok (null (current-global-context)))
  (ok (null *system-cert-store*))
  (ok (null cl-stack-ssl::*exported-pem-path*))
  (testing "restoring gives a working context with the trust store"
    (restore-ssl-state)
    (ok (%usable-global-ctx-p))
    (ok *system-cert-store* "the OS trust store is installed again")))

;;; A child SBCL loads this system, saves an executable and runs it. Before
;;; the hooks the saved SSL_CTX was dead in the new process and SSL_new
;;; faulted inside libssl.

(defun %loaded-system-directories ()
  (remove-duplicates
   (loop for name in (asdf:already-loaded-systems)
         for dir = (ignore-errors (asdf:system-source-directory name))
         when dir collect (namestring dir))
   :test #'string=))

(defun %saved-image-script (exe)
  "The child's script, as source text: it is read in CL-USER, where this
package's symbols would not be the ones meant."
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
                (cl+ssl:ensure-initialized)
                (cl-stack-ssl:ssl-free
                 (cl-stack-ssl:ssl-new (cl-stack-ssl:current-global-context)))
                (if cl-stack-ssl:*system-cert-store* \"ok\" \"no trust store\"))
            (error (e) (format nil \"error: ~~a\" e))))
  (finish-output)
  (uiop:quit 0))
(setf uiop:*image-entry-point* 'probe-main)
(uiop:dump-image ~s :executable t)
"
            registry (uiop:native-namestring exe))))

(defun %child-lisp-command (script)
  "The command that runs SCRIPT in a new process of this Lisp, or NIL."
  #+sbcl (list (uiop:native-namestring sb-ext:*runtime-pathname*)
               "--core" (uiop:native-namestring sb-ext:*core-pathname*)
               "--noinform" "--non-interactive"
               "--no-sysinit" "--no-userinit"
               "--load" (uiop:native-namestring script))
  #+ccl (list (first (uiop:raw-command-line-arguments))
              "--no-init" "--batch" "--load" (uiop:native-namestring script))
  #+miser (list (uiop:native-namestring (miser-sys:executable-pathname))
                "--" (uiop:native-namestring script))
  #-(or sbcl ccl miser) (progn script nil))

(defun %run-saved-image (script-text-fn)
  "Write the child's script (SCRIPT-TEXT-FN of the executable path), run it to
save an executable, run that. Returns (values saved-p child-log run-output
run-error-output). Deletes the executable."
  (uiop:with-temporary-file (:pathname script :type "lisp" :keep nil)
    (let* ((dir (uiop:ensure-directory-pathname (uiop:pathname-directory-pathname script)))
           (exe (merge-pathnames (format nil "cl-stack-ssl-image-~36r~a"
                                         (random (expt 36 6) (make-random-state t))
                                         (if (uiop:os-windows-p) ".exe" ""))
                                 dir)))
      (with-open-file (s script :direction :output :if-exists :supersede)
        (write-string (funcall script-text-fn exe) s))
      (unwind-protect
           (multiple-value-bind (out err code)
               (uiop:run-program (%child-lisp-command script)
                                 :output :string :error-output :string :ignore-error-status t)
             (declare (ignore out))
             (let ((saved (and (eql 0 code) (probe-file exe) t))
                   (log (format nil "exit ~a:~%~a" code (subseq err (max 0 (- (length err) 2000))))))
               (if saved
                   (multiple-value-bind (run run-err)
                       (uiop:run-program (list (uiop:native-namestring exe))
                                         :output :string :error-output :string
                                         :ignore-error-status t)
                     (values t log
                             (string-trim '(#\Space #\Tab #\Return #\Newline) run)
                             run-err))
                   (values nil log nil nil))))
        (uiop:delete-file-if-exists exe)))))

(deftest saved-image-makes-ssl-objects
  #-(or sbcl ccl miser) (skip "the saved-image test starts its child with SBCL, CCL or Miser")
  #+(or sbcl ccl miser)
  (multiple-value-bind (saved log run run-err) (%run-saved-image #'%saved-image-script)
    (ok saved (format nil "the child saved an executable (~a)" log))
    (when saved
      (ok (equal "ok" run)
          (format nil "the saved image makes SSL objects: ~a~a" run run-err)))))

;;; #25: a program that closes its foreign libraries before the dump (it never
;;; uses TLS) must still start. The init hook used to call into libcrypto, and
;;; SBCL treats an init-hook error as fatal.

(defun %closed-libraries-script (exe)
  "Child script: load cl-stack-ssl, close every CFFI library, save EXE whose
entry point prints whether a trust store was installed."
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
  (format t \"~~a~~%\" (if cl-stack-ssl:*system-cert-store* \"store\" \"started\"))
  (finish-output)
  (uiop:quit 0))
(dolist (lib (cffi:list-foreign-libraries :loaded-only t))
  (cffi:close-foreign-library lib))
(setf uiop:*image-entry-point* 'probe-main)
(uiop:dump-image ~s :executable t)
"
            registry (uiop:native-namestring exe))))

(deftest saved-image-starts-without-libcrypto
  #-(or sbcl ccl miser) (skip "the saved-image test starts its child with SBCL, CCL or Miser")
  #+(or sbcl ccl miser)
  (if (and (member :ccl *features*) (null (cl-stack-ssl/paths:overlay-libraries)))
      ;; #57: CCL with a system OpenSSL (Homebrew's is OpenSSL 4, not a
      ;; supported target) segfaults closing libssl + libcrypto before the dump.
      (skip "CCL with no overlay: closing a system libssl + libcrypto before a dump is not supported (#57)")
      (multiple-value-bind (saved log run run-err) (%run-saved-image #'%closed-libraries-script)
        (ok saved (format nil "the child saved an executable (~a)" log))
        (when saved
          (ok (equal "started" run)
              (format nil "the image starts and installs no trust store: ~a~a" run run-err))
          (ok (not (search "cl-stack-ssl" run-err))
              (format nil "no warning when TLS is simply not loaded: ~a" run-err))))))
