(defpackage #:cl-stack-ssl/rules
  (:use #:cl)
  (:import-from #:policy-protocol #:parse-policy #:evaluate-policy #:decision-effect)
  (:export #:*trust-settings-entry-policy* #:*trust-settings-domain-policy*
           #:entry-facts #:domain-facts #:policy-verdict #:policy-keep-p))

(in-package #:cl-stack-ssl/rules)

;;; #81: the macOS trust-settings rules (#58) in the logic family, the source
;;; of truth for %TRUST-SETTINGS-VERDICT and %KEYCHAIN-ANCHOR-P
;;; (src/system-certs.lisp). Loaded by the test system only: cl-stack-ssl
;;; does not load the logic stack (load cost measured in #81).

(defparameter *trust-settings-entry-policy*
  (parse-policy
   '(defpolicy trust-settings-entry (:combining :forbid-overrides)
     ;; An entry applies to TLS unless it names another policy, an
     ;; application or a host / e-mail policy string.
     (permit :id "trust-root"
             :when (and (or (result 1) (no-result))
                        (not (policy other)) (not (restricted))))
     (permit :id "trust-as-root"
             :when (and (result 2) (not (policy other)) (not (restricted))))
     (forbid :id "deny"
             :when (and (result 3) (not (policy other)) (not (restricted))))
     (ask :id "unspecified"
          :when (and (result 4) (not (policy other)) (not (restricted))))))
  "What one trust-settings entry says for TLS: :PERMIT TrustRoot / TrustAsRoot
(no kSecTrustSettingsResult is TrustRoot), :FORBID Deny, :ASK Unspecified,
:NO-DECISION when it does not apply to TLS or has another result.")

(defparameter *trust-settings-domain-policy*
  (parse-policy
   '(defpolicy trust-settings-domains
     (:combining :last-match :default (forbid :id "not-an-anchor"))
     ;; Last match decides: user over admin over system, any of them over
     ;; the system-anchor fallback.
     (permit :id "system-anchor" :when (anchor))
     (permit :id "system-trust" :when (system trust))
     (forbid :id "system-deny" :when (system deny))
     (forbid :id "system-unspecified" :when (system unspecified))
     (permit :id "admin-trust" :when (admin trust))
     (forbid :id "admin-deny" :when (admin deny))
     (forbid :id "admin-unspecified" :when (admin unspecified))
     (permit :id "user-trust" :when (user trust))
     (forbid :id "user-deny" :when (user deny))
     (forbid :id "user-unspecified" :when (user unspecified))))
  "Whether a certificate goes into the bundle: :PERMIT keeps it. Context facts:
(anchor) for a system anchor, (DOMAIN VERDICT) for each domain with a verdict.")

(defun entry-facts (entry)
  "Context facts of ENTRY, a plist as %TRUST-SETTINGS-ENTRY makes."
  (append (if (getf entry :result)
              (list (list :result (getf entry :result)))
              (list (list :no-result)))
          (when (eq (getf entry :policy) :other) (list (list :policy :other)))
          (when (getf entry :restricted) (list (list :restricted)))))

(defun policy-verdict (entries)
  "%TRUST-SETTINGS-VERDICT by *TRUST-SETTINGS-ENTRY-POLICY*: :NONE (no settings)
→ NIL; an empty array means always trust as root; else the first entry with a
decision gives it."
  (cond ((eq entries :none) nil)
        ((null entries) :trust)
        (t (dolist (entry entries nil)
             (case (decision-effect
                    (evaluate-policy *trust-settings-entry-policy*
                                     (list :action "tls" :context (entry-facts entry))))
               (:permit (return :trust))
               (:forbid (return :deny))
               (:ask (return :unspecified)))))))

(defun domain-facts (verdicts anchorp)
  "Context facts of VERDICTS (user, admin, system) and ANCHORP."
  (append (when anchorp (list (list :anchor)))
          (loop for domain in '(:user :admin :system)
                for verdict in verdicts
                when verdict collect (list domain verdict))))

(defun policy-keep-p (verdicts anchorp)
  "%KEYCHAIN-ANCHOR-P by *TRUST-SETTINGS-DOMAIN-POLICY*."
  (eq :permit
      (decision-effect
       (evaluate-policy *trust-settings-domain-policy*
                        (list :action "tls" :context (domain-facts verdicts anchorp))))))
