;;; Generated from rules/trust-settings.lisp by
;;; (cl-stack-ssl/rules:write-trust-rules). Do not edit:
;;; change the policies there and regenerate (#81).

(in-package :cl-stack-ssl)

(defun %trust-entry-decision (context)
  (let ((facts
         (mapcar
          (lambda (fact)
            (mapcar
             (lambda (x)
               (cond ((rationalp x) x) ((floatp x) (rational x))
                     (t (string-downcase (string x)))))
             fact))
          context)))
    (declare (ignorable facts))
    (flet ((compares (op prefix n)
             (some
              (lambda (fact)
                (let ((x (car (last fact))))
                  (and (= (length fact) (1+ (length prefix)))
                       (equal prefix (butlast fact)) (rationalp x)
                       (funcall op x n))))
              facts)))
      (declare (ignorable (function compares)))
      (cond
       ((and (member '("result" 3) facts :test #'equal)
             (not (member '("policy" "other") facts :test #'equal))
             (not (member '("restricted") facts :test #'equal)))
        (values :forbid "deny"))
       ((and (member '("result" 4) facts :test #'equal)
             (not (member '("policy" "other") facts :test #'equal))
             (not (member '("restricted") facts :test #'equal)))
        (values :ask "unspecified"))
       ((and
         (or (member '("result" 1) facts :test #'equal)
             (member '("no-result") facts :test #'equal))
         (not (member '("policy" "other") facts :test #'equal))
         (not (member '("restricted") facts :test #'equal)))
        (values :permit "trust-root"))
       ((and (member '("result" 2) facts :test #'equal)
             (not (member '("policy" "other") facts :test #'equal))
             (not (member '("restricted") facts :test #'equal)))
        (values :permit "trust-as-root"))
       (t (values :no-decision nil))))))

(defun %trust-domain-decision (context)
  (let ((facts
         (mapcar
          (lambda (fact)
            (mapcar
             (lambda (x)
               (cond ((rationalp x) x) ((floatp x) (rational x))
                     (t (string-downcase (string x)))))
             fact))
          context)))
    (declare (ignorable facts))
    (flet ((compares (op prefix n)
             (some
              (lambda (fact)
                (let ((x (car (last fact))))
                  (and (= (length fact) (1+ (length prefix)))
                       (equal prefix (butlast fact)) (rationalp x)
                       (funcall op x n))))
              facts)))
      (declare (ignorable (function compares)))
      (cond
       ((member '("user" "unspecified") facts :test #'equal)
        (values :forbid "user-unspecified"))
       ((member '("user" "deny") facts :test #'equal)
        (values :forbid "user-deny"))
       ((member '("user" "trust") facts :test #'equal)
        (values :permit "user-trust"))
       ((member '("admin" "unspecified") facts :test #'equal)
        (values :forbid "admin-unspecified"))
       ((member '("admin" "deny") facts :test #'equal)
        (values :forbid "admin-deny"))
       ((member '("admin" "trust") facts :test #'equal)
        (values :permit "admin-trust"))
       ((member '("system" "unspecified") facts :test #'equal)
        (values :forbid "system-unspecified"))
       ((member '("system" "deny") facts :test #'equal)
        (values :forbid "system-deny"))
       ((member '("system" "trust") facts :test #'equal)
        (values :permit "system-trust"))
       ((member '("anchor") facts :test #'equal)
        (values :permit "system-anchor"))
       (t (values :forbid "not-an-anchor"))))))
