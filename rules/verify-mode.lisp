(in-package #:cl-stack-ssl/rules)

;;; #84: which checks each verify mode runs, the source of truth for
;;; %VERIFY-CHECK-P (src/handshake.lisp), shipped as src/verify-rules.lisp.
;;; Context facts: (check C), (mode M), (hostname) when given, (certificate)
;;; when the server presented one. :PERMIT runs the check.

(defparameter *verify-mode-policy*
  (parse-policy
   '(defpolicy verify-mode-checks (:combining :forbid-overrides)
     (permit :id "chain"
             :when (and (check chain) (or (mode required) (mode optional) (mode chain))))
     (permit :id "certificate"
             :when (and (check certificate) (or (mode required) (mode chain))))
     (permit :id "host"
             :when (and (check host) (or (mode required) (mode optional))
                        (hostname) (certificate)))
     (permit :id "hostname"
             :when (and (check hostname) (or (mode required) (mode optional))))))
  "Which checks a verify mode runs: :CHAIN the chain result (any check at all),
:CERTIFICATE a certificate is needed, :HOST the certificate must name the
host, :HOSTNAME the caller must give one.")

(defun policy-verify-check-p (check mode &key hostname certificate)
  "%VERIFY-CHECK-P with EVALUATE-POLICY on *VERIFY-MODE-POLICY*."
  (cl-stack-ssl::%verify-check-p
   check mode :hostname hostname :certificate certificate
   :decide (lambda (facts)
             (decision-effect
              (evaluate-policy *verify-mode-policy* (list :action "tls" :context facts))))))
