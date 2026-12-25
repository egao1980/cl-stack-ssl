(defpackage #:cl-stack-ssl/rules
  (:use #:cl)
  (:import-from #:policy-protocol
                #:parse-policy #:evaluate-policy #:decision-effect #:policy-to-lisp)
  (:export #:*trust-settings-entry-policy* #:*trust-settings-domain-policy*
           #:policy-verdict #:policy-keep-p
           #:trust-rules-forms #:trust-rules-pathname #:write-trust-rules))

(in-package #:cl-stack-ssl/rules)

;;; #81: the macOS trust-settings rules (#58) in the logic family, the source
;;; of truth for %TRUST-SETTINGS-VERDICT and %KEYCHAIN-ANCHOR-P
;;; (src/system-certs.lisp). cl-stack-ssl runs src/trust-rules.lisp, made from
;;; these policies by WRITE-TRUST-RULES (policy-protocol:policy-to-lisp), and
;;; does not load the logic stack (load cost measured in #81). Change a rule
;;; here, then run (cl-stack-ssl/rules:write-trust-rules) and commit both.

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

(defun trust-rules-forms ()
  "The forms of src/trust-rules.lisp: the in-package form, then the entry and
domain policies as plain functions (POLICY-TO-LISP)."
  (list '(in-package :cl-stack-ssl)
        (policy-to-lisp *trust-settings-entry-policy*
                        :function-name 'cl-stack-ssl::%trust-entry-decision)
        (policy-to-lisp *trust-settings-domain-policy*
                        :function-name 'cl-stack-ssl::%trust-domain-decision)))

(defun trust-rules-pathname ()
  (asdf:system-relative-pathname "cl-stack-ssl" "src/trust-rules.lisp"))

(defun write-trust-rules (&optional (pathname (trust-rules-pathname)))
  "Write TRUST-RULES-FORMS to PATHNAME (default: src/trust-rules.lisp)."
  (with-open-file (out pathname :direction :output :if-exists :supersede
                                :external-format :utf-8)
    (with-standard-io-syntax
        (let ((*package* (find-package '#:cl-stack-ssl))
              (*print-case* :downcase)
              (*print-pretty* t)
              (*print-right-margin* 80))
          (format out ";;; Generated from rules/trust-settings.lisp by~%~
                     ;;; (cl-stack-ssl/rules:write-trust-rules). Do not edit:~%~
                     ;;; change the policies there and regenerate (#81).~%")
          (dolist (form (trust-rules-forms))
            (terpri out)
            (write form :stream out)
            (terpri out)))))
  pathname)
