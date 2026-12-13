(in-package #:cl-stack-ssl/tests)

(defun %env (name)
  (let ((value (uiop:getenv name)))
    (when (and value (plusp (length value)))
      value)))

(defun %call-with-env (name value fn)
  (let ((old (%env name)))
    (unwind-protect
         (progn
           (if value
               (setf (uiop:getenv name) value)
               (setf (uiop:getenv name) ""))
           (funcall fn))
      (if old
          (setf (uiop:getenv name) old)
          (setf (uiop:getenv name) "")))))

(defun %source-of (descriptors source)
  (find source descriptors :key (lambda (d) (getf d :source))))

(deftest discover-finds-os-store
  (let ((found (discover-system-cert-store)))
    (ok found "OS or env trust store is visible")
    (ok (every #'consp found))
    (ok (every (lambda (d) (getf d :source)) found))))

(deftest ensure-installs-global-store
  (let ((applied (ensure-system-cert-store :errorp t)))
    (ok applied)
    (ok *system-cert-store*)
    (ok (equal (getf (first applied) :source)
               (getf (first *system-cert-store*) :source)))))

(deftest env-file-override
  (uiop:with-temporary-file (:pathname path :keep t :type "pem")
    (with-open-file (out path :direction :output :if-exists :supersede)
      (write-line "-----BEGIN CERTIFICATE-----" out)
      (write-line "-----END CERTIFICATE-----" out))
    (%call-with-env
     "SSL_CERT_FILE" (uiop:native-namestring path)
     (lambda ()
       (let ((found (discover-system-cert-store)))
         (ok (%source-of found :env-file))
         (ok (equal (probe-file (getf (%source-of found :env-file) :path))
                    (probe-file path))))))))

(deftest ensure-ssl-still-reports-version
  (multiple-value-bind (ok version) (ensure-ssl)
    (ok ok)
    (ok (string= version +openssl-version+))))

(deftest discover-keeps-platform-source
  "Staging SSL_CERT_FILE for overlay OpenSSL must not look like a user override.
   Starts from a clean environment: the image running the suite (the cl-repo
   client loads cl-stack-ssl too) may have exported its own SSL_CERT_FILE."
  (let ((cl-stack-ssl::*staged-ssl-cert-file* nil)
        (cl-stack-ssl::*staged-ssl-cert-dir* nil)
        (*system-cert-store* nil))
    (%call-with-env
     "SSL_CERT_FILE" nil
     (lambda ()
       (%call-with-env
        "CL_STACK_SSL_STAGED_SSL_CERT_FILE" nil
        (lambda ()
          (ensure-system-cert-store :errorp nil)
          (ng (%source-of (discover-system-cert-store) :env-file))))))))

(deftest inherited-staged-file-is-not-an-override
  "A child image inherits SSL_CERT_FILE and the staged marker, not the Lisp variable."
  (uiop:with-temporary-file (:pathname path :type "pem")
    (let ((native (uiop:native-namestring path))
          (cl-stack-ssl::*staged-ssl-cert-file* nil))
      (%call-with-env
       "SSL_CERT_FILE" native
       (lambda ()
         (%call-with-env
          "CL_STACK_SSL_STAGED_SSL_CERT_FILE" native
          (lambda ()
            (ng (%source-of (discover-system-cert-store) :env-file)))))))))

(defun %call-with-staging (file marker staged fn)
  "Run FN with SSL_CERT_FILE, its inherited marker and the Lisp staged value set."
  (let ((cl-stack-ssl::*staged-ssl-cert-file* staged))
    (%call-with-env
     "SSL_CERT_FILE" file
     (lambda ()
       (%call-with-env
        "CL_STACK_SSL_STAGED_SSL_CERT_FILE" marker
        (lambda () (funcall fn)))))))

(defun %apply-rejected-file (path)
  "Apply a :FILE descriptor OpenSSL rejects; staging on, errors downgraded."
  (handler-bind ((warning #'muffle-warning))
    (ssl-ctx-use-system-cert-store (cl-stack-ssl::%global-ssl-ctx)
                                   :descriptors `((:source :file :path ,path))
                                   :errorp nil
                                   :setenv t)))

(defun %staging-state ()
  (list (%env "SSL_CERT_FILE")
        (%env "CL_STACK_SSL_STAGED_SSL_CERT_FILE")
        cl-stack-ssl::*staged-ssl-cert-file*))

(deftest rejected-ca-file-is-not-staged
  "A CA file OpenSSL refuses must not end up in SSL_CERT_FILE (issue #32)."
  (uiop:with-temporary-file (:pathname path :type "pem")
    (with-open-file (out path :direction :output :if-exists :supersede)
      (write-line "not a certificate" out))
    (%call-with-staging
     nil nil nil
     (lambda ()
       (ng (%apply-rejected-file (uiop:native-namestring path)))
       (ok (equal '(nil nil nil) (%staging-state))
           "nothing staged")))))

(deftest rejected-ca-file-keeps-previous-staging
  "A rejected CA file leaves an earlier staged path in place."
  (uiop:with-temporary-file (:pathname good :type "pem")
    (uiop:with-temporary-file (:pathname bad :type "pem")
      (with-open-file (out bad :direction :output :if-exists :supersede)
        (write-line "not a certificate" out))
      (let ((good (uiop:native-namestring good)))
        (%call-with-staging
         good good good
         (lambda ()
           (ng (%apply-rejected-file (uiop:native-namestring bad)))
           (ok (equal (list good good good) (%staging-state))
               "previous staging kept")))))))

(deftest pem-cert-count-positive
  (let ((desc (or (%source-of *system-cert-store* :keychain)
                  (%source-of *system-cert-store* :windows-root)
                  (%source-of *system-cert-store* :file)
                  (%source-of *system-cert-store* :env-file))))
    (if (and desc (getf desc :count))
        (ok (plusp (getf desc :count)) "exported/file store has at least one CA")
        (skip "store has no :count (dir or winstore-only)"))))

(deftest live-verify-example-com
  (if (not (equal "1" (uiop:getenv "CL_STACK_SSL_LIVE")))
      (skip "set CL_STACK_SSL_LIVE=1 to hit example.com with :verify t")
      (let* ((sock (usocket:socket-connect "example.com" 443
                                           :element-type '(unsigned-byte 8)
                                           :timeout 15))
             (ssl (cl+ssl:make-ssl-client-stream
                   (usocket:socket-stream sock)
                   :hostname "example.com"
                   :verify t
                   :external-format '(:utf-8 :eol-style :crlf))))
        (unwind-protect
             (progn
               (format ssl "GET / HTTP/1.1~%Host: example.com~%Connection: close~%~%")
               (force-output ssl)
               (ok (search "HTTP/" (read-line ssl) :test #'char-equal)))
          (ignore-errors (close ssl))
          (ignore-errors (usocket:socket-close sock))))))

(deftest cl+ssl-uses-the-overlay-openssl
  (let ((ssl (cl-stack-ssl/paths:overlay-library-files)))
    (if (null ssl)
        (ok t "no overlay libraries in this tree (system OpenSSL in use)")
        (let ((lib (find "LIBSSL" (cffi:list-foreign-libraries)
                         :key (lambda (l) (symbol-name (cffi:foreign-library-name l))) :test #'string=)))
          (ok lib)
          (ok (equal (namestring (cffi:foreign-library-pathname lib)) (namestring ssl))
              "libssl is the overlay's")
          ;; the overlay's libcrypto answers (OpenSSL 3)
          (ok (<= #x30000000 (cffi:foreign-funcall "OpenSSL_version_num" :unsigned-long)))))))

;;; #34: the exported trust store is one content-addressed file per store
;;; content, reused by every process, instead of a new temp file each time.

(defun %call-with-scratch-dir (fn)
  (let ((dir (uiop:ensure-directory-pathname
              (merge-pathnames (format nil "cl-stack-ssl-test-~36R/" (random (expt 36 8)))
                               (uiop:temporary-directory)))))
    (ensure-directories-exist dir)
    (unwind-protect (funcall fn dir)
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))

(defun %pem-files (dir)
  (directory (merge-pathnames "*.pem" dir)))

(deftest exported-pem-is-reused-across-processes
  #-darwin (skip "Keychain export is macOS only")
  #+darwin
  (%call-with-scratch-dir
   (lambda (dir)
     (let ((uiop:*temporary-directory* dir)
           (cl-stack-ssl::*trust-store-directory* dir)
           (cl-stack-ssl::*exported-pem-path* nil))
       (let ((first (getf (cl-stack-ssl::%export-keychain-pem) :path)))
         ;; what a new process starts with
         (setf cl-stack-ssl::*exported-pem-path* nil)
         (let ((second (getf (cl-stack-ssl::%export-keychain-pem) :path)))
           (ok (equal first second) "same store, same file")
           (ok (= 1 (length (%pem-files dir))) "no file per process")))))))

(defun %der (&rest octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
                              :initial-contents octets))

(deftest pem-bundle-is-content-addressed
  (%call-with-scratch-dir
   (lambda (dir)
     (let* ((cl-stack-ssl::*trust-store-directory* dir)
            (a (cl-stack-ssl::%store-pem-bundle (list (%der 1 2 3))))
            (again (cl-stack-ssl::%store-pem-bundle (list (%der 1 2 3))))
            (b (cl-stack-ssl::%store-pem-bundle (list (%der 4 5)))))
       (ok (equal a again) "same content, same file")
       (ok (not (equal a b)) "new content, new file")
       (ok (= 2 (length (%pem-files dir))))
       (ok (null (directory (merge-pathnames "*.tmp" dir))) "no temp file left")
       (ok (search "AQID" (uiop:read-file-string a)) "the bundle holds the certificate")
       (testing "a deleted bundle is written again"
         (delete-file a)
         (let ((c (cl-stack-ssl::%store-pem-bundle (list (%der 1 2 3)))))
           (ok (equal a c))
           (ok (probe-file c))))))))
