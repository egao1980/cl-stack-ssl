(in-package #:cl-stack-ssl)

;;; Overlay OpenSSL is built with --prefix=$BUILD/prefix, so
;;; SSL_CTX_set_default_verify_paths looks in a directory that does not
;;; exist on the consumer machine. Honor SSL_CERT_FILE / SSL_CERT_DIR when
;;; set; otherwise load the OS trust store (PEM bundle / hashed dir,
;;; macOS Keychain, Windows ROOT + org.openssl.winstore:).

(defvar *auto-system-cert-store* t
  "When true, ASDF load installs the OS trust store on cl+ssl's global SSL_CTX.
   Set CL_STACK_SSL_NO_SYSTEM_CERTS=1 to skip the load-time hook.")

(defvar *system-cert-store* nil
  "Descriptors last applied by ENSURE-SYSTEM-CERT-STORE, or NIL.")

(defvar *staged-ssl-cert-file* nil
  "SSL_CERT_FILE path we staged (not a user override).")

(defvar *staged-ssl-cert-dir* nil
  "SSL_CERT_DIR path we staged (not a user override).")

(define-condition system-cert-store-error (error)
  ((message :initarg :message :reader system-cert-store-error-message))
  (:report (lambda (c stream)
             (format stream "cl-stack-ssl system cert store: ~A"
                     (system-cert-store-error-message c)))))

(defparameter *unix-ca-files*
  '("/etc/ssl/certs/ca-certificates.crt"
    "/etc/pki/tls/certs/ca-bundle.crt"
    "/etc/ssl/ca-bundle.pem"
    "/etc/pki/tls/cacert.pem"
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
    "/etc/ssl/cert.pem"
    "/opt/homebrew/etc/openssl@3/cert.pem"
    "/usr/local/etc/openssl@3/cert.pem"
    "/opt/homebrew/etc/openssl@1.1/cert.pem"
    "/usr/local/etc/openssl@1.1/cert.pem"))

(defparameter *unix-ca-dirs*
  '("/etc/ssl/certs"
    "/etc/pki/tls/certs"
    "/system/etc/security/cacerts"))

#+abcl
(cffi:defcfun ("getenv" %libc-getenv) :pointer (name :string))

#+abcl
(cffi:defcfun ("setenv" %libc-setenv) :int (name :string) (value :string)
  (overwrite :int))

(defun %env (name)
  #+abcl
  (let ((pointer (%libc-getenv name)))
    (when (and pointer (not (cffi:null-pointer-p pointer)))
      (let ((value (cffi:foreign-string-to-lisp pointer)))
        (when (plusp (length value)) value))))
  #-abcl
  (let ((value (uiop:getenv name)))
    (when (and value (plusp (length value)))
      value)))

(defun (setf %env) (value name)
  "Set environment variable NAME to VALUE, a string (empty clears it). ABCL
has no (SETF UIOP:GETENV); set the libc environment there, which is what
OpenSSL reads."
  #+abcl (progn (%libc-setenv name (or value "") 1) value)
  #-abcl (progn (setf (uiop:getenv name) value) value))

(defun %parse-path (path)
  (cond
    ((pathnamep path) path)
    ((and (stringp path) (plusp (length path)))
     ;; Env vars are OS-native (C:\... on Windows). PARSE-NATIVE-NAMESTRING
     ;; keeps the drive; PATHNAME + ENSURE-PATHNAME :DEFAULTS can yield D:C:\...
     (or (ignore-errors (uiop:parse-native-namestring path))
         (pathname path)))
    (t (pathname path))))

(defun %native-path (path)
  (let ((p (%parse-path path)))
    (uiop:native-namestring
     (if (uiop:absolute-pathname-p p)
         p
         (merge-pathnames p)))))

(defun %existing-file (path)
  (when path
    (let ((p (%parse-path path)))
      (when (uiop:file-exists-p p)
        (%native-path p)))))

(defun %existing-dir (path)
  (when path
    (let ((p (%parse-path path)))
      (when (uiop:directory-exists-p p)
        (%native-path (uiop:ensure-directory-pathname p))))))

(defun %split-path-list (value)
  (when (and value (plusp (length value)))
    (uiop:split-string value :separator
                       #+(or win32 windows) ";"
                       #-(or win32 windows) ":")))

(defun %pem-cert-count (path)
  (with-open-file (in path :direction :input :if-does-not-exist nil)
    (unless in
      (return-from %pem-cert-count 0))
    (loop for line = (read-line in nil nil)
          while line
          count (search "BEGIN CERTIFICATE" line :test #'char-equal))))

(defun %probe-unix-files ()
  (loop for path in *unix-ca-files*
        for existing = (%existing-file path)
        when existing
          collect `(:source :file :path ,existing :count ,(%pem-cert-count existing))))

(defun %probe-unix-dirs ()
  (loop for path in *unix-ca-dirs*
        for existing = (%existing-dir path)
        when existing
          collect `(:source :dir :path ,existing)))

(defun %user-env (name staged)
  "SSL_CERT_* set by the user, ignoring values we staged ourselves.
   STAGED is this image's staged value; CL_STACK_SSL_STAGED_<NAME> carries
   it to child processes, which inherit NAME but not the Lisp variable."
  (let ((value (%env name))
        (inherited (%env (concatenate 'string "CL_STACK_SSL_STAGED_" name))))
    (when (and value
               (not (and staged (string= value staged)))
               (not (and inherited (string= value inherited))))
      value)))

(defun %env-descriptors ()
  (append
   (let ((file (%existing-file (%user-env "SSL_CERT_FILE" *staged-ssl-cert-file*))))
     (when file
       (list `(:source :env-file :path ,file :count ,(%pem-cert-count file)))))
   (loop for dir in (%split-path-list (%user-env "SSL_CERT_DIR" *staged-ssl-cert-dir*))
         for existing = (%existing-dir dir)
         when existing
           collect `(:source :env-dir :path ,existing))))

;;; --- PEM encode ----------------------------------------------------------------

(defcfun-overlay :crypto ("EVP_EncodeBlock" %evp-encode-block) :int
  (out :pointer) (in :pointer) (n :int))

(defcfun-overlay :crypto ("SHA256" %sha256) :pointer
  (data :pointer) (len :size) (md :pointer))

(defun %octets-to-base64 (octets)
  "OCTETS in padded base64 (RFC 4648), by libcrypto's EVP_EncodeBlock (#59)."
  (if (zerop (length octets))
      ""
      (%with-octets-pointer (in n) octets
        (cffi:with-foreign-object (out :uint8 (1+ (* 4 (ceiling n 3))))
          (let ((len (%evp-encode-block out in n)))
            (cffi:foreign-string-to-lisp out :count len :encoding :ascii))))))

(defun %der-to-pem (der)
  (with-output-to-string (s)
    (write-line "-----BEGIN CERTIFICATE-----" s)
    (loop with b64 = (%octets-to-base64 der)
          for i from 0 below (length b64) by 64
          do (write-line (subseq b64 i (min (length b64) (+ i 64))) s))
    (write-line "-----END CERTIFICATE-----" s)))

;;; The exported bundle is staged as SSL_CERT_FILE for child processes, so it
;;; must outlive this process. One file per store content, named by its
;;; SHA-256, in a per-user cache directory: every process with the same store
;;; reuses it; a new file appears only when the store changes (#34).

(defvar *trust-store-directory* nil
  "Directory for exported trust-store PEM bundles (macOS Keychain, Windows
ROOT). NIL: the user cache directory, $XDG_CACHE_HOME/cl-stack-ssl/
(~/.cache/cl-stack-ssl/ by default).")

(defvar *exported-pem-path* nil
  "PEM bundle this process exported last, or NIL.")

(defun %trust-store-directory ()
  (uiop:ensure-directory-pathname
   (or *trust-store-directory* (uiop:xdg-cache-home "cl-stack-ssl/"))))

(defun %pem-bundle-text (ders)
  (with-output-to-string (out)
    (dolist (der ders)
      (write-string (%der-to-pem der) out)
      (terpri out))))

(defun %sha256-hex (string)
  "Hex SHA-256 of the ASCII STRING, through the loaded libcrypto."
  (%with-octets-pointer (in n) (map '(vector (unsigned-byte 8)) #'char-code string)
    (cffi:with-foreign-object (md :uint8 32)
      (%sha256 in n md)
      (format nil "~(~{~2,'0x~}~)" (coerce (%foreign-octets md 32) 'list)))))

(defun %store-pem-bundle (ders)
  "Write DERS as a PEM bundle named by its content hash unless that file is
there already; return its path. Written beside the final name and renamed into
place, so a reader never sees a partial bundle."
  (let* ((text (%pem-bundle-text ders))
         (dir (ensure-directories-exist (%trust-store-directory)))
         (path (merge-pathnames
                (make-pathname :name (format nil "trust-store-~A" (%sha256-hex text))
                               :type "pem")
                dir)))
    (unless (probe-file path)
      (let ((tmp (uiop:with-temporary-file (:pathname tmp :keep t
                                            :directory dir
                                            :prefix "trust-store-"
                                            :type "tmp")
                   tmp)))
        (unwind-protect
             (progn
               (with-open-file (out tmp :direction :output :if-exists :supersede)
                 (write-string text out))
               (handler-case (rename-file tmp path)
                 ;; another process won the race: same content, keep its file
                 (file-error (e)
                   (unless (probe-file path) (error e)))))
          (when (probe-file tmp)
            (delete-file tmp)))))
    (setf *exported-pem-path* path)))

;;; --- macOS trust settings (#58) ------------------------------------------------
;;;
;;; SecTrustSettingsCopyCertificates returns every certificate that HAS trust
;;; settings, whatever they say: "Never Trust", S/MIME only, one host only.
;;; Each certificate is kept only when its settings make it a TLS anchor. The
;;; user domain wins over the admin domain, which wins over the system domain;
;;; a domain with no entry for TLS leaves the decision to the next. With no
;;; decision, a system anchor (SecTrustCopyAnchorCertificates) stays and any
;;; other certificate is left out. Go's crypto/x509 (root_darwin) reads the
;;; settings the same way.

(defun %trust-entry-facts (entry)
  "Context facts of ENTRY, a plist as %TRUST-SETTINGS-ENTRY makes, for the
entry rules (rules/trust-settings.lisp)."
  (append (if (getf entry :result)
              (list (list :result (getf entry :result)))
              (list (list :no-result)))
          (when (eq (getf entry :policy) :other) (list (list :policy :other)))
          (when (getf entry :restricted) (list (list :restricted)))))

(defun %trust-domain-facts (verdicts anchorp)
  "Context facts of VERDICTS (user, admin, system) and ANCHORP for the domain
rules (rules/trust-settings.lisp)."
  (append (when anchorp (list (list :anchor)))
          (loop for domain in '(:user :admin :system)
                for verdict in verdicts
                when verdict collect (list domain verdict))))

(defun %trust-settings-verdict (entries &optional (decide #'%trust-entry-decision))
  "What one trust-settings domain says about a certificate for TLS. ENTRIES is
that domain's trust-settings array as a list of plists, or :NONE when the
domain has no settings for the certificate. An entry has :RESULT (the
kSecTrustSettingsResult number, NIL when absent: TrustRoot), :POLICY (:SSL,
:OTHER, or NIL for every policy) and :RESTRICTED (true when it names an
application or a host / e-mail policy string). An empty array means \"always
trust as root\". The first entry with a decision decides; DECIDE maps an
entry's facts to :PERMIT, :FORBID, :ASK or :NO-DECISION (default: the
generated entry rules, src/trust-rules.lisp).
→ :TRUST (TrustRoot, TrustAsRoot), :DENY, :UNSPECIFIED, or NIL."
  (cond ((eq entries :none) nil)
        ((null entries) :trust)
        (t (dolist (entry entries nil)
             (case (funcall decide (%trust-entry-facts entry))
               (:permit (return :trust))
               (:forbid (return :deny))
               (:ask (return :unspecified)))))))

(defun %keychain-anchor-p (verdicts anchorp &optional (decide #'%trust-domain-decision))
  "True when a certificate goes into the trust bundle. VERDICTS: the
%TRUST-SETTINGS-VERDICT of the user, admin and system domains, in that order;
the first that is not NIL decides, and only :TRUST keeps it (a Deny or an
Unspecified override drops even a system anchor). No decision: keep it only
when ANCHORP, a system anchor. DECIDE maps the facts to :PERMIT (keep) or
another effect (default: the generated domain rules, src/trust-rules.lisp)."
  (eq :permit (funcall decide (%trust-domain-facts verdicts anchorp))))

;;; --- macOS Keychain ------------------------------------------------------------

#+darwin
(progn
  (cffi:define-foreign-library security
    (t (:framework "Security")))
  (cffi:define-foreign-library corefoundation
    (t (:framework "CoreFoundation")))

  (defvar *darwin-security-loaded* nil)

  (defun %ensure-darwin-security ()
    (unless *darwin-security-loaded*
      (cffi:use-foreign-library corefoundation)
      (cffi:use-foreign-library security)
      (setf *darwin-security-loaded* t)))

  (cffi:defcfun ("CFRelease" %cf-release) :void (object :pointer))
  (cffi:defcfun ("CFArrayGetCount" %cf-array-get-count) :long (array :pointer))
  (cffi:defcfun ("CFArrayGetValueAtIndex" %cf-array-get-value-at-index) :pointer
    (array :pointer)
    (index :long))
  (cffi:defcfun ("CFDataGetLength" %cf-data-get-length) :long (data :pointer))
  (cffi:defcfun ("CFDataGetBytePtr" %cf-data-get-byte-ptr) :pointer (data :pointer))
  (cffi:defcfun ("SecTrustCopyAnchorCertificates" %sec-trust-copy-anchor-certificates)
      :int32
    (anchors :pointer))
  (cffi:defcfun ("SecTrustSettingsCopyCertificates" %sec-trust-settings-copy-certificates)
      :int32
    (domain :int32)
    (certs :pointer))
  (cffi:defcfun ("SecCertificateCopyData" %sec-certificate-copy-data) :pointer
    (cert :pointer))

  (cffi:defcfun ("SecTrustSettingsCopyTrustSettings" %sec-trust-settings-copy-trust-settings)
      :int32
    (cert :pointer)
    (domain :int32)
    (settings :pointer))
  (cffi:defcfun ("SecPolicyCopyProperties" %sec-policy-copy-properties) :pointer
    (policy :pointer))
  (cffi:defcfun ("CFDictionaryGetValue" %cf-dictionary-get-value) :pointer
    (dictionary :pointer)
    (key :pointer))
  (cffi:defcfun ("CFNumberGetValue" %cf-number-get-value) :boolean
    (number :pointer)
    (type :long)
    (out :pointer))
  (cffi:defcfun ("CFStringCreateWithCString" %cf-string-create-with-c-string) :pointer
    (allocator :pointer)
    (string :string)
    (encoding :uint32))
  (cffi:defcfun ("CFEqual" %cf-equal) :boolean (a :pointer) (b :pointer))
  (defconstant +sec-trust-settings-domain-user+ 0)
  (defconstant +sec-trust-settings-domain-admin+ 1)
  (defconstant +err-sec-success+ 0)
  (defconstant +sec-trust-settings-domain-system+ 2)
  (defconstant +cf-number-sint32-type+ 3)
  (defconstant +cf-string-encoding-utf8+ #x08000100)
  (defun %cfdata-octets (data)
    (%foreign-octets (%cf-data-get-byte-ptr data) (%cf-data-get-length data)))

  (defun %sec-cert-der (cert)
    (let ((data (%sec-certificate-copy-data cert)))
      (when (or (cffi:null-pointer-p data) (not data))
        (return-from %sec-cert-der nil))
      (unwind-protect (%cfdata-octets data)
        (%cf-release data))))

  (defun %cf-constant (name)
    "Value of the CFStringRef global NAME of Security.framework, or a null pointer."
    (let ((p (cffi:foreign-symbol-pointer name)))
      (if p (cffi:mem-ref p :pointer) (cffi:null-pointer))))
  (defun %ssl-policy-p (policy)
    "True when POLICY, a SecPolicyRef, is the SSL policy (kSecPolicyAppleSSL)."
    (let ((properties (%sec-policy-copy-properties policy)))
      (unless (cffi:null-pointer-p properties)
        (unwind-protect
             (let ((oid (%cf-dictionary-get-value properties (%cf-constant "kSecPolicyOid")))
                   (ssl (%cf-constant "kSecPolicyAppleSSL")))
               (and (not (cffi:null-pointer-p oid))
                    (not (cffi:null-pointer-p ssl))
                    (%cf-equal oid ssl)))
          (%cf-release properties)))))
  (defparameter *trust-settings-keys*
    '(:result "kSecTrustSettingsResult"
      :policy "kSecTrustSettingsPolicy"
      :policy-string "kSecTrustSettingsPolicyString"
      :application "kSecTrustSettingsApplication")
    "Keys of a trust-settings dictionary (CFSTR macros in SecTrustSettings.h).")
  (defun %call-with-trust-settings-keys (fn)
    "Call FN with a plist of CFStrings for *TRUST-SETTINGS-KEYS*; release them."
    (let ((keys (loop for (key name) on *trust-settings-keys* by #'cddr
                      append (list key (%cf-string-create-with-c-string
                                        (cffi:null-pointer) name +cf-string-encoding-utf8+)))))
      (unwind-protect (funcall fn keys)
        (loop for (nil value) on keys by #'cddr
              unless (cffi:null-pointer-p value)
                do (%cf-release value)))))
  (defun %trust-settings-entry (dictionary keys)
    "One trust-settings CFDictionary as the plist %TRUST-SETTINGS-VERDICT reads."
    (flet ((value (key)
             (let ((v (%cf-dictionary-get-value dictionary (getf keys key))))
               (unless (cffi:null-pointer-p v) v))))
      (let ((result (value :result))
            (policy (value :policy)))
        (list :result (and result
                           (cffi:with-foreign-object (n :int32)
                             (and (%cf-number-get-value result +cf-number-sint32-type+ n)
                                  (cffi:mem-ref n :int32))))
              :policy (and policy (if (%ssl-policy-p policy) :ssl :other))
              :restricted (and (or (value :policy-string) (value :application)) t)))))
  (defun %certificate-trust-settings (cert domain keys)
    "CERT's trust settings in DOMAIN as a list of entries, or :NONE when it has
none there (or they cannot be read)."
    (cffi:with-foreign-object (out :pointer)
      (setf (cffi:mem-ref out :pointer) (cffi:null-pointer))
      (let ((array (and (= (%sec-trust-settings-copy-trust-settings cert domain out)
                           +err-sec-success+)
                        (cffi:mem-ref out :pointer))))
        (if (or (null array) (cffi:null-pointer-p array))
            :none
            (unwind-protect
                 (loop for i below (%cf-array-get-count array)
                       collect (%trust-settings-entry
                                (%cf-array-get-value-at-index array i) keys))
              (%cf-release array))))))
  (defun %keychain-certificate-trusted-p (cert anchorp keys)
    "True when CERT is a TLS anchor by its user, admin and system trust settings
(%KEYCHAIN-ANCHOR-P). ANCHORP: it is a system anchor."
    (%keychain-anchor-p
     (loop for domain in (list +sec-trust-settings-domain-user+
                               +sec-trust-settings-domain-admin+
                               +sec-trust-settings-domain-system+)
           collect (%trust-settings-verdict (%certificate-trust-settings cert domain keys)))
     anchorp))
  (defun %map-certificate-array (copy fn)
    "Call FN on each SecCertificateRef of the CFArray COPY makes (COPY: a function
of an out pointer → OSStatus), then release the array. Nothing on failure."
    (cffi:with-foreign-object (out :pointer)
      (setf (cffi:mem-ref out :pointer) (cffi:null-pointer))
      (when (= (funcall copy out) +err-sec-success+)
        (let ((array (cffi:mem-ref out :pointer)))
          (unless (cffi:null-pointer-p array)
            (unwind-protect
                 (dotimes (i (%cf-array-get-count array))
                   (funcall fn (%cf-array-get-value-at-index array i)))
              (%cf-release array)))))))
  (defun %export-keychain-pem ()
    (%ensure-darwin-security)
    (let ((ders '()))
      (%call-with-trust-settings-keys
       (lambda (keys)
         (flet ((collect (anchorp)
                  (lambda (cert)
                    (when (%keychain-certificate-trusted-p cert anchorp keys)
                      (let ((der (%sec-cert-der cert)))
                        (when der (push der ders)))))))
           (%map-certificate-array #'%sec-trust-copy-anchor-certificates (collect t))
           (dolist (domain (list +sec-trust-settings-domain-admin+
                                 +sec-trust-settings-domain-user+))
             (%map-certificate-array
              (lambda (out) (%sec-trust-settings-copy-certificates domain out))
              (collect nil))))))
      ;; Dedup identical DER blobs (anchors often overlap trust-settings).
      (let ((unique (remove-duplicates (nreverse ders) :test #'equalp :from-end t)))
        (unless unique
          (return-from %export-keychain-pem nil))
        (let ((path (%store-pem-bundle unique)))
          `(:source :keychain
            :path ,(%native-path path)
            :count ,(length unique)))))))

;;; --- Windows ROOT store --------------------------------------------------------

#+(or win32 windows)
(progn
  (cffi:define-foreign-library crypt32
    (t (:default "crypt32")))

  (defvar *crypt32-loaded* nil)

  (defun %ensure-crypt32 ()
    (unless *crypt32-loaded*
      (cffi:use-foreign-library crypt32)
      (setf *crypt32-loaded* t)))

  (cffi:defcfun ("CertOpenSystemStoreA" %cert-open-system-store-a) :pointer
    (prov :pointer)
    (subsystem :string))
  (cffi:defcfun ("CertEnumCertificatesInStore" %cert-enum-certificates-in-store)
      :pointer
    (store :pointer)
    (context :pointer))
  (cffi:defcfun ("CertCloseStore" %cert-close-store) :int
    (store :pointer)
    (flags :uint32))

  (cffi:defcstruct cert-context      ; wincrypt.h CERT_CONTEXT
    (encoding-type :uint32)
    (encoded :pointer)
    (encoded-size :uint32)
    (info :pointer)
    (store :pointer))
  ;; CERT_CONTEXT on x64: DWORD, pad, BYTE*, DWORD, pad, CERT_INFO*, HCERTSTORE
  (defun %cert-context-der (ctx)
    (%foreign-octets (cffi:foreign-slot-value ctx '(:struct cert-context) 'encoded)
                     (cffi:foreign-slot-value ctx '(:struct cert-context) 'encoded-size)))

  (defun %export-windows-root-pem ()
    (%ensure-crypt32)
    (let ((store (%cert-open-system-store-a (cffi:null-pointer) "ROOT")))
      (when (cffi:null-pointer-p store)
        (return-from %export-windows-root-pem nil))
      (unwind-protect
           (let ((ders '())
                 (ctx (cffi:null-pointer)))
             (loop
               (setf ctx (%cert-enum-certificates-in-store store ctx))
               (when (cffi:null-pointer-p ctx)
                 (return))
               (push (%cert-context-der ctx) ders))
             (unless ders
               (return-from %export-windows-root-pem nil))
             (let ((path (%store-pem-bundle (nreverse ders))))
               `(:source :windows-root
                 :path ,(%native-path path)
                 :count ,(length ders))))
        (%cert-close-store store 0)))))

;;; --- OpenSSL store URI (Windows winstore) --------------------------------------

(defun %ssl-ctx-load-verify-store (ctx uri)
  (let ((ptr (%overlay-foreign-symbol-pointer "SSL_CTX_load_verify_store")))
    (unless ptr
      (return-from %ssl-ctx-load-verify-store nil))
    (= 1 (cffi:foreign-funcall-pointer ptr () :pointer ctx :string uri :int))))

(defun %winstore-available-p ()
  (and (or (member :win32 *features*) (member :windows *features*))
       (not (null (%overlay-foreign-symbol-pointer "SSL_CTX_load_verify_store")))))

;;; --- Discover / apply ----------------------------------------------------------

(defun discover-system-cert-store ()
  "Return OS trust-store descriptors (plists with :SOURCE and usually :PATH).

   :SOURCE is one of :ENV-FILE :ENV-DIR :FILE :DIR :KEYCHAIN :WINDOWS-ROOT :WINSTORE.
   SSL_CERT_FILE / SSL_CERT_DIR win when they name an existing path."
  (let ((from-env (%env-descriptors)))
    (when from-env
      (return-from discover-system-cert-store from-env)))
  (or
   #+darwin
   (ignore-errors
     (let ((keychain (%export-keychain-pem)))
       (when keychain (list keychain))))
   #+(or win32 windows)
   (let ((windows (ignore-errors (%export-windows-root-pem)))
         (winstore (when (%winstore-available-p)
                     '((:source :winstore :uri "org.openssl.winstore:")))))
     (append (when windows (list windows)) winstore))
   (let ((files (%probe-unix-files)))
     (if files
         (list (first files))
         (%probe-unix-dirs)))))

(defun %global-ssl-ctx ()
  (cl+ssl:ensure-initialized)
  (or (%cl+ssl-value "*SSL-GLOBAL-CONTEXT*")
      (error 'system-cert-store-error
             :message "cl+ssl global SSL_CTX is not initialized")))

(defun %resolve-ctx (context)
  (cond
    ((eq context :global) (%global-ssl-ctx))
    ((and (cffi:pointerp context) (not (cffi:null-pointer-p context))) context)
    (t (error 'system-cert-store-error
              :message (format nil "invalid SSL_CTX ~S" context)))))

;; Staged only after OpenSSL accepted PATH: a rejected location must not
;; leak to later :default contexts or child processes (issue #32).
(defun %stage-cert-env (name path)
  "Export PATH as NAME (SSL_CERT_FILE / SSL_CERT_DIR) unless the user set NAME."
  (let ((file-p (string= name "SSL_CERT_FILE")))
    (unless (%user-env name (if file-p *staged-ssl-cert-file* *staged-ssl-cert-dir*))
      (setf (%env name) path
            (%env (concatenate 'string "CL_STACK_SSL_STAGED_" name)) path)
      (if file-p
          (setf *staged-ssl-cert-file* path)
          (setf *staged-ssl-cert-dir* path)))))

(defcfun-overlay :ssl ("SSL_CTX_load_verify_locations" %ssl-ctx-load-verify-locations) :int
  (ctx :pointer) (file :pointer) (dir :pointer))

(defun %load-verify-location (ctx path &key directory)
  "SSL_CTX_load_verify_locations: add the CA file PATH, a native namestring (with
DIRECTORY, a hashed CA directory), to CTX's trust store. Signals
SYSTEM-CERT-STORE-ERROR when OpenSSL rejects it."
  (cffi:with-foreign-string (p path)
    (with-openssl-call ("SSL_CTX_load_verify_locations"
                        :fail (lambda (ret)
                                (declare (ignore ret))
                                (%err-clear-error)
                                (error 'system-cert-store-error
                                       :message (format nil "OpenSSL rejected the CA ~:[file~;directory~] ~a"
                                                        directory path))))
      (if directory
          (%ssl-ctx-load-verify-locations ctx (cffi:null-pointer) p)
          (%ssl-ctx-load-verify-locations ctx p (cffi:null-pointer))))))

(defun %apply-descriptor (ctx descriptor &key setenv)
  (let ((source (getf descriptor :source))
        (path (getf descriptor :path))
        (uri (getf descriptor :uri)))
    (ecase source
      ((:env-file :file :keychain :windows-root)
       (unless (and path (uiop:file-exists-p path))
         (error 'system-cert-store-error
                :message (format nil "CA file missing: ~A" path)))
       (%load-verify-location ctx path)
       (when setenv
         (%stage-cert-env "SSL_CERT_FILE" path))
       descriptor)
      ((:env-dir :dir)
       (unless (and path (uiop:directory-exists-p path))
         (error 'system-cert-store-error
                :message (format nil "CA directory missing: ~A" path)))
       (%load-verify-location ctx path :directory t)
       (when setenv
         (%stage-cert-env "SSL_CERT_DIR" path))
       descriptor)
      (:winstore
       (unless (%ssl-ctx-load-verify-store ctx (or uri "org.openssl.winstore:"))
         (error 'system-cert-store-error
                :message "SSL_CTX_load_verify_store(org.openssl.winstore:) failed"))
       descriptor))))

(defun ssl-ctx-use-system-cert-store (ctx &key (descriptors (discover-system-cert-store))
                                            (errorp t)
                                            (setenv nil))
  "Load DESCRIPTORS (from DISCOVER-SYSTEM-CERT-STORE) into SSL_CTX pointer CTX.
   SETENV is off here — only ENSURE-SYSTEM-CERT-STORE stages SSL_CERT_* so
   later cl+ssl:make-context :verify-location :default keeps working."
  (unless descriptors
    (when errorp
      (error 'system-cert-store-error :message "no system CA store found"))
    (return-from ssl-ctx-use-system-cert-store nil))
  (let ((applied '()))
    (dolist (desc descriptors)
      (handler-case
          (push (%apply-descriptor ctx desc :setenv setenv) applied)
        (error (c)
          (if errorp
              (error c)
              (warn "cl-stack-ssl: skipped ~S: ~A" (getf desc :source) c)))))
    (nreverse applied)))

(defun ensure-system-cert-store (&key (context :global) (errorp t))
  "Install the OS trust store on CONTEXT (`:global` or an SSL_CTX pointer).

   Returns the applied descriptor list. Also sets SSL_CERT_FILE / SSL_CERT_DIR
   when they were unset, so cl+ssl:make-context :verify-location :default works
   on overlay OpenSSL. Idempotent."
  (let* ((descriptors (discover-system-cert-store))
         (ctx (%resolve-ctx context))
         (applied (ssl-ctx-use-system-cert-store
                   ctx :descriptors descriptors :errorp errorp :setenv t)))
    (when applied
      (setf *system-cert-store* applied))
    applied))

(defun %auto-install-system-cert-store ()
  (when (and *auto-system-cert-store*
             (not (%env "CL_STACK_SSL_NO_SYSTEM_CERTS")))
    (let ((applied (ensure-system-cert-store :errorp nil)))
      (unless applied
        (warn "cl-stack-ssl: no system CA store found; TLS verify needs SSL_CERT_FILE or SSL_CERT_DIR")))))

(eval-when (:load-toplevel :execute)
  (%auto-install-system-cert-store))
