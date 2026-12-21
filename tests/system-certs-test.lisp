(in-package #:cl-stack-ssl/tests)

(defun %env (name)
  (let ((value (cl-stack-ssl::%env name)))
    (when (and value (plusp (length value)))
      value)))

(defun %call-with-env (name value fn)
  (let ((old (%env name)))
    (unwind-protect
         (progn
           (if value
               (setf (cl-stack-ssl::%env name) value)
               (setf (cl-stack-ssl::%env name) ""))
           (funcall fn))
      (if old
          (setf (cl-stack-ssl::%env name) old)
          (setf (cl-stack-ssl::%env name) "")))))

(defun %source-of (descriptors source)
  (find source descriptors :key (lambda (d) (getf d :source))))

;;; macOS trust settings (#58): what one domain's settings say for TLS, and
;;; which certificates become anchors. Canned settings, no keychain.

(deftest keychain-trust-settings-verdicts
  (flet ((v (entries) (cl-stack-ssl::%trust-settings-verdict entries)))
    (ok (eq :trust (v '())) "an empty array: always trust as root")
    (ok (null (v :none)) "no settings in this domain")
    (ok (eq :trust (v '((:result 1)))) "TrustRoot")
    (ok (eq :trust (v '((:result 2 :policy :ssl)))) "TrustAsRoot for TLS")
    (ok (eq :trust (v '((:policy :ssl)))) "no result: TrustRoot")
    (ok (eq :deny (v '((:result 3)))) "Never Trust")
    (ok (eq :deny (v '((:result 3 :policy :ssl)))) "Never Trust for TLS")
    (ok (null (v '((:result 1 :policy :other)))) "S/MIME only: nothing for TLS")
    (ok (null (v '((:result 1 :policy :ssl :restricted t)))) "one host only: no anchor")
    (ok (eq :unspecified (v '((:result 4)))) "Unspecified")
    (ok (eq :deny (v '((:result 1 :policy :other) (:result 3 :policy :ssl))))
        "the first entry that applies to TLS decides")))

(deftest keychain-anchor-decision
  (flet ((keep (verdicts anchorp) (cl-stack-ssl::%keychain-anchor-p verdicts anchorp)))
    (ok (keep '(nil nil nil) t) "a system anchor with no override")
    (ng (keep '(nil nil nil) nil) "settings that say nothing for TLS")
    (ng (keep '(:deny nil :trust) t) "user Never Trust beats the system")
    (ng (keep '(nil :deny nil) t) "admin Never Trust")
    (ng (keep '(:unspecified nil nil) t) "an Unspecified override drops an anchor")
    (ok (keep '(:trust :deny nil) nil) "user beats admin")
    (ok (keep '(nil :trust nil) nil) "an admin-trusted root")))

#+darwin
(defun %trust-entry-of (result policy &optional host)
  "Build a trust-settings CFDictionary in memory (kSecTrustSettingsResult RESULT,
POLICY :SSL or :BASIC, a policy string HOST) and read it back as an entry."
  (cl-stack-ssl::%call-with-trust-settings-keys
   (lambda (keys)
     (cffi:with-foreign-objects ((ks :pointer 3) (vs :pointer 3) (n :int32))
       (setf (cffi:mem-ref n :int32) result)
       (let ((num (cffi:foreign-funcall "CFNumberCreate" :pointer (cffi:null-pointer)
                                                         :long 3 :pointer n :pointer))
             (pol (ecase policy
                    (:ssl (cffi:foreign-funcall "SecPolicyCreateSSL" :boolean t
                                                                     :pointer (cffi:null-pointer) :pointer))
                    (:basic (cffi:foreign-funcall "SecPolicyCreateBasicX509" :pointer))))
             (hs (and host (cffi:foreign-funcall "CFStringCreateWithCString"
                                                 :pointer (cffi:null-pointer) :string host
                                                 :uint32 #x08000100 :pointer)))
             (count 0))
         (flet ((put (key value)
                  (setf (cffi:mem-aref ks :pointer count) (getf keys key)
                        (cffi:mem-aref vs :pointer count) value)
                  (incf count)))
           (put :result num)
           (put :policy pol)
           (when hs (put :policy-string hs)))
         (let ((dict (cffi:foreign-funcall
                      "CFDictionaryCreate" :pointer (cffi:null-pointer) :pointer ks :pointer vs
                      :long count
                      :pointer (cffi:foreign-symbol-pointer "kCFTypeDictionaryKeyCallBacks")
                      :pointer (cffi:foreign-symbol-pointer "kCFTypeDictionaryValueCallBacks")
                      :pointer)))
           (prog1 (cl-stack-ssl::%trust-settings-entry dict keys)
             (dolist (o (list dict num pol hs))
               (when o (cffi:foreign-funcall "CFRelease" :pointer o :void))))))))))

#+darwin
(deftest keychain-trust-settings-dictionaries
  "Security.framework dictionaries read into entries: no keychain change."
  (ok (equal '(:result 3 :policy :ssl :restricted nil) (%trust-entry-of 3 :ssl))
      "Never Trust for SSL")
  (ok (equal '(:result 1 :policy :other :restricted nil) (%trust-entry-of 1 :basic))
      "another policy")
  (ok (equal '(:result 2 :policy :ssl :restricted t) (%trust-entry-of 2 :ssl "example.org"))
      "one host only"))

(deftest pem-base64-matches-rfc-4648
  (loop for (in out) in '(("" "") ("f" "Zg==") ("fo" "Zm8=") ("foo" "Zm9v")
                          ("foob" "Zm9vYg==") ("fooba" "Zm9vYmE=") ("foobar" "Zm9vYmFy"))
        do (ok (equal out (cl-stack-ssl::%octets-to-base64 (%bytes in))) in)))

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
          (ok (<= #x30000000 (%foreign-funcall-overlay "OpenSSL_version_num" :unsigned-long)))))))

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
