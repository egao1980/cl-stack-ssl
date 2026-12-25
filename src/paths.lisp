(defpackage #:cl-stack-ssl/paths
  (:use #:cl)
  (:export #:overlay-library-directory
           #:overlay-library-files
           #:pin-cl+ssl-libraries
           #:overlay-libraries-open-p
           #:reopen-overlay-libraries
           #:overlay-libraries))

(in-package #:cl-stack-ssl/paths)

;;; Point cl+ssl at this package's OpenSSL before cl+ssl defines its foreign
;;; libraries. Without this cl+ssl searches fixed paths first: on macOS it
;;; takes /opt/homebrew/opt/openssl/lib, which Homebrew now points at OpenSSL
;;; 4 — a release that removed functions cl+ssl still calls (ASN1_STRING_data).

(defun platform-directory-name ()
  (format nil "~A-~A"
          (cond ((uiop:os-macosx-p) "darwin") ((uiop:os-windows-p) "windows") (t "linux"))
          #+(or arm64 aarch64) "arm64" #-(or arm64 aarch64) "amd64"))

(defun candidate-names (which)
  (ecase which
    (:ssl (cond ((uiop:os-macosx-p) '("libssl.3.dylib" "libssl.dylib"))
                ((uiop:os-windows-p) '("libssl-3-x64.dll"))
                (t '("libssl.so.3" "libssl.so"))))
    (:crypto (cond ((uiop:os-macosx-p) '("libcrypto.3.dylib" "libcrypto.dylib"))
                   ((uiop:os-windows-p) '("libcrypto-3-x64.dll"))
                   (t '("libcrypto.so.3" "libcrypto.so"))))))

(defun library-file (directory which)
  (loop for name in (candidate-names which)
        for path = (merge-pathnames name directory)
        when (probe-file path) return path))

(defun overlay-library-directory ()
  "Directory holding this package's libssl and libcrypto: native/ in a
cl-repository install, lib/<os>-<arch>/ in a checkout with built libraries,
or NIL. CL_STACK_SSL_SYSTEM_OPENSSL=1 disables the overlay."
  (unless (member (uiop:getenv "CL_STACK_SSL_SYSTEM_OPENSSL") '("1" "true" "yes") :test #'equal)
    (let ((root (asdf:system-source-directory "cl-stack-ssl")))
      (find-if (lambda (dir) (and (library-file dir :ssl) (library-file dir :crypto)))
               (list (merge-pathnames "native/" root)
                     (merge-pathnames (format nil "lib/~A/" (platform-directory-name)) root))))))

(defun overlay-library-files ()
  "(values libssl libcrypto) of the overlay, or NIL."
  (let ((dir (overlay-library-directory)))
    (when dir
      (values (library-file dir :ssl) (library-file dir :crypto)))))

(defvar *overlay-libraries* '()
  "CFFI names of cl+ssl's libcrypto and libssl records, in load order, when
they hold the overlay's files.")

(defun overlay-libraries ()
  "CFFI names of the overlay's libcrypto and libssl records, in load order, or
NIL when cl+ssl uses other libraries."
  *overlay-libraries*)

(defun %define-library-paths (macro path)
  "Point cl+ssl's library record at PATH with cl+ssl/config's MACRO (it takes
an unevaluated path). → the CFFI library records it defined."
  (let ((before (cffi:list-foreign-libraries :loaded-only nil)))
    (eval (list (find-symbol macro "CL+SSL/CONFIG") (namestring path)))
    (set-difference (cffi:list-foreign-libraries :loaded-only nil) before)))

(defun %record-overlay-libraries (names)
  (dolist (name names)
    (setf *overlay-libraries* (append (remove name *overlay-libraries*) (list name)))))

(defun %repin-loaded-cl+ssl (ssl crypto)
  "ABCL, cl+ssl loaded before this system (dexador does that): point its
library records at CRYPTO and SSL and run cl+ssl:reload, which closes the
ones its own search opened (the JVM's system LibreSSL on macOS, #74) and
opens these. → the CFFI names of the records now open on CRYPTO and SSL."
  (%define-library-paths "DEFINE-LIBCRYPTO-PATH" crypto)
  (%define-library-paths "DEFINE-LIBSSL-PATH" ssl)
  (let ((*features* (remove :cl+ssl-foreign-libs-already-loaded *features*)))
    (uiop:symbol-call "CL+SSL" "RELOAD"))
  (loop for path in (list crypto ssl)
        for record = (find-if (lambda (lib)
                                (let ((p (cffi:foreign-library-pathname lib)))
                                  (and p (equal (namestring p) (namestring path)))))
                              (cffi:list-foreign-libraries))
        when record collect (cffi:foreign-library-name record)))

(defun pin-cl+ssl-libraries ()
  "Make cl+ssl use the overlay's OpenSSL. Returns the libssl path, or NIL when
there is no overlay.

On SBCL, CCL and ECL the overlay libraries are opened here, by absolute path,
and cl+ssl is told they are loaded (:cl+ssl-foreign-libs-already-loaded), so
neither loading cl+ssl nor cl+ssl:reload closes and reopens them (#38).
Reopening libssl on macOS let SBCL re-link its functions to the system
LibreSSL, which Security.framework loads for the trust store, and SSL_CTX_new
faulted. There a warning says so when cl+ssl was loaded earlier: it keeps the
libraries it chose.

On ABCL the paths are only defined and the feature is left off: cl+ssl then
loads the records itself and binds its crypto functions to libcrypto instead
of CFFI's :DEFAULT, which resolves the JVM's process-global LibreSSL first
(#65). cl-stack-ssl/image.lisp sets the feature once cl+ssl is loaded, so a
later reload still leaves the libraries open. When cl+ssl was loaded earlier
the records are pointed at the overlay and cl+ssl:reload opens it (#74)."
  (multiple-value-bind (ssl crypto) (overlay-library-files)
    (when ssl
      (cond ((and (find-package "CL+SSL") (member :abcl *features*))
             (%record-overlay-libraries (%repin-loaded-cl+ssl ssl crypto)))
            ((find-package "CL+SSL")
             (warn "cl+ssl was loaded before cl-stack-ssl; it keeps the OpenSSL it found, not ~A" ssl))
            (t
             (let ((records (append (%define-library-paths "DEFINE-LIBCRYPTO-PATH" crypto)
                                    (%define-library-paths "DEFINE-LIBSSL-PATH" ssl))))
               (if (member :abcl *features*)
                   (%record-overlay-libraries
                    (mapcar #'cffi:foreign-library-name records))
                   (progn
                     (%record-overlay-libraries
                      (mapcar (lambda (record)
                                (let ((name (cffi:foreign-library-name record)))
                                  (cffi:load-foreign-library name)
                                  name))
                              records))
                     (pushnew :cl+ssl-foreign-libs-already-loaded *features*))))))
      ssl)))

(defun overlay-libraries-open-p ()
  "True when the overlay's libcrypto and libssl are open through CFFI."
  (and *overlay-libraries*
       (every #'cffi:foreign-library-loaded-p *overlay-libraries*)))

(defun reopen-overlay-libraries ()
  "Close and open again the overlay's libssl and libcrypto when they are open.
CCL reopens a saved image's libraries newest first, and Security.framework,
opened after them for the trust store, would bring the system LibreSSL in
before them. Run before the image is saved, this makes them the newest."
  (when (overlay-libraries-open-p)
    (dolist (name (reverse *overlay-libraries*))
      (cffi:close-foreign-library name))
    (dolist (name *overlay-libraries*)
      (cffi:load-foreign-library name))
    t))

(pin-cl+ssl-libraries)
