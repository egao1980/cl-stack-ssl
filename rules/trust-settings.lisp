(defpackage #:cl-stack-ssl/rules
  (:use #:cl)
  (:import-from #:policy-protocol
                #:parse-policy #:evaluate-policy #:decision-effect #:policy-to-lisp)
  (:export #:*trust-settings-entry-policy* #:*trust-settings-domain-policy*
           #:policy-verdict #:policy-keep-p
           #:*verify-mode-policy* #:policy-verify-check-p
           #:generated-paths #:generated-forms #:write-generated-rules))

(in-package #:cl-stack-ssl/rules)

;;; #81: the macOS trust-settings rules (#58) in the logic family, the source
;;; of truth for %TRUST-SETTINGS-VERDICT and %KEYCHAIN-ANCHOR-P
;;; (src/system-certs.lisp). cl-stack-ssl runs src/trust-rules.lisp, made from
;;; these policies by WRITE-GENERATED-RULES (rules/generate.lisp), and does
;;; not load the logic stack (load cost measured in #81).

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

(defun policy-verdict (entries)
  "%TRUST-SETTINGS-VERDICT with EVALUATE-POLICY on *TRUST-SETTINGS-ENTRY-POLICY*."
  (cl-stack-ssl::%trust-settings-verdict
   entries
   (lambda (facts)
     (decision-effect
      (evaluate-policy *trust-settings-entry-policy* (list :action "tls" :context facts))))))

(defun policy-keep-p (verdicts anchorp)
  "%KEYCHAIN-ANCHOR-P with EVALUATE-POLICY on *TRUST-SETTINGS-DOMAIN-POLICY*."
  (cl-stack-ssl::%keychain-anchor-p
   verdicts anchorp
   (lambda (facts)
     (decision-effect
      (evaluate-policy *trust-settings-domain-policy* (list :action "tls" :context facts))))))
