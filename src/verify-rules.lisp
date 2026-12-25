;;; Generated from rules/verify-mode.lisp by
;;; (cl-stack-ssl/rules:write-generated-rules). Do not edit:
;;; change the policies there and regenerate.

(in-package :cl-stack-ssl)

(defun %verify-mode-decision (context)
  (flet ((proper-list-p (x)
           (and (listp x) (handler-case (list-length x) (type-error nil nil))
                t))
         (constant-symbol-p (x)
           (and x (symbolp x)
                (or (keywordp x)
                    (let ((n (symbol-name x)))
                      (not
                       (and (> (length n) 1)
                            (char= (char n 0) #\QUESTION_MARK)))))))
         (finite-real-p (x)
           (or (rationalp x)
               (and (floatp x)
                    (<= (- most-positive-long-float) x
                        most-positive-long-float)))))
    (unless (proper-list-p context)
      (error "~S: the context must be a list of facts" context))
    (let ((facts
           (mapcar
            (lambda (fact)
              (unless
                  (and (consp fact) (proper-list-p fact)
                       (or (stringp (first fact))
                           (constant-symbol-p (first fact)))
                       (every
                        (lambda (x)
                          (or (stringp x) (finite-real-p x)
                              (constant-symbol-p x)))
                        (rest fact)))
                (error
                 "~S: a context fact is a ground atom (REL ARG...) of names and numbers"
                 fact))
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
         ((and (member '("check" "chain") facts :test #'equal)
               (or (member '("mode" "required") facts :test #'equal)
                   (member '("mode" "optional") facts :test #'equal)
                   (member '("mode" "chain") facts :test #'equal)))
          (values :permit "chain"))
         ((and (member '("check" "certificate") facts :test #'equal)
               (or (member '("mode" "required") facts :test #'equal)
                   (member '("mode" "chain") facts :test #'equal)))
          (values :permit "certificate"))
         ((and (member '("check" "host") facts :test #'equal)
               (or (member '("mode" "required") facts :test #'equal)
                   (member '("mode" "optional") facts :test #'equal))
               (member '("hostname") facts :test #'equal)
               (member '("certificate") facts :test #'equal))
          (values :permit "host"))
         ((and (member '("check" "hostname") facts :test #'equal)
               (or (member '("mode" "required") facts :test #'equal)
                   (member '("mode" "optional") facts :test #'equal)))
          (values :permit "hostname"))
         (t (values :no-decision nil)))))))
