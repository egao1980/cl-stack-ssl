(in-package #:cl-stack-ssl/rules)

;;; The policies compiled to plain CL (policy-protocol:policy-to-lisp) for
;;; cl-stack-ssl to run without the logic stack (#81, #84). Change a policy,
;;; then run (cl-stack-ssl/rules:write-generated-rules) and commit both; the
;;; test generated-rules-match-the-policies fails until then.

(defun %generated-files ()
  "(PATH SOURCE FORM...) for each generated file, PATH and SOURCE relative to
the cl-stack-ssl system."
  (list (list "src/trust-rules.lisp" "rules/trust-settings.lisp"
              (policy-to-lisp *trust-settings-entry-policy*
                              :function-name 'cl-stack-ssl::%trust-entry-decision)
              (policy-to-lisp *trust-settings-domain-policy*
                              :function-name 'cl-stack-ssl::%trust-domain-decision))
        (list "src/verify-rules.lisp" "rules/verify-mode.lisp"
              (policy-to-lisp *verify-mode-policy*
                              :function-name 'cl-stack-ssl::%verify-mode-decision))))

(defun generated-paths ()
  "Paths of the generated files, relative to the cl-stack-ssl system."
  (mapcar #'first (%generated-files)))

(defun generated-forms (path)
  "The forms of the generated file PATH (one of GENERATED-PATHS) as the
policies make them now."
  (cons '(in-package :cl-stack-ssl)
        (cddr (or (assoc path (%generated-files) :test #'string=)
                  (error "~s is not a generated file: ~s" path (generated-paths))))))

(defun write-generated-rules (&optional (directory (asdf:system-source-directory "cl-stack-ssl")))
  "Write each generated file under DIRECTORY (default: the cl-stack-ssl
sources). → the pathnames written."
  (loop for (path source) in (%generated-files)
        for pathname = (merge-pathnames path directory)
        do (ensure-directories-exist pathname)
           (with-open-file (out pathname :direction :output :if-exists :supersede
                                         :external-format :utf-8)
             (with-standard-io-syntax
               (let ((*package* (find-package '#:cl-stack-ssl))
                     (*print-case* :downcase)
                     (*print-pretty* t)
                     (*print-right-margin* 80))
                 (format out ";;; Generated from ~a by~%~
                              ;;; (cl-stack-ssl/rules:write-generated-rules). Do not edit:~%~
                              ;;; change the policies there and regenerate.~%"
                         source)
                 (dolist (form (generated-forms path))
                   (terpri out)
                   (write form :stream out)
                   (terpri out)))))
        collect pathname))
