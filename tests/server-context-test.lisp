(in-package #:cl-stack-ssl/tests)

;;; MAKE-TLS-SERVER-CONTEXT.  tests/certs/server.crt is self-signed, so it is
;;; also the client CA and the client's certificate here.

(defun %call-with-server-context (function &rest args)
  (let ((ctx (apply #'make-tls-server-context args)))
    (unwind-protect (funcall function ctx)
      (cl+ssl:ssl-ctx-free ctx))))

(deftest server-context-has-the-tls-defaults
  (%call-with-server-context
   (lambda (ctx)
     (ok (= +tls1-2-version+ (ssl-ctx-min-proto-version ctx)))
     (ok (notany (lambda (name) (search "CBC" name)) (ssl-ctx-cipher-names ctx))))))

(deftest server-context-serves-its-certificate
  (%call-with-server-context
   (lambda (ctx)
     (ok (equal "pong"
                (%with-loopback
                 (lambda (stream)
                   (cl+ssl:with-global-context (ctx)
                     (let ((tls (cl+ssl:make-ssl-server-stream stream)))
                       (unwind-protect (%ping-pong-server tls)
                         (ignore-errors (close tls))))))
                 (lambda (stream)
                   (%client stream :hostname "localhost" :ca-file (%cert "server.crt")))))))
   :certificate (%cert "server.crt") :key (%cert "server.key")))

(deftest server-context-refuses-half-a-config
  (ok (signals (make-tls-server-context :client-verify :required) 'tls-error))
  (ok (signals (make-tls-server-context :certificate (%cert "server.crt")) 'tls-error)))

(deftest server-context-refuses-a-bad-file
  ;; missing, and not a key
  (dolist (certificate (list "/nonexistent/x.crt" (%cert "server.key")))
    (ok (signals (make-tls-server-context :certificate certificate
                                          :key (%cert "server.key"))
                 'tls-error)))
  (ok (signals (make-tls-server-context :certificate (%cert "server.crt")
                                        :key (%cert "server.crt"))
               'tls-error)))

;;; A client certificate and a second connection with the first one's session.

(defun %serve-tls (port-fn ctx connections)
  "Serve CONNECTIONS TLS connections on CTX: one line back, then close."
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                                        :element-type '(unsigned-byte 8)))
         (thread (bt2:make-thread
                  (lambda ()
                    (dotimes (i connections)
                      (let ((conn (usocket:socket-accept listener)))
                        (unwind-protect
                             (handler-case
                                 (cl+ssl:with-global-context (ctx)
                                   (let ((tls (cl+ssl:make-ssl-server-stream
                                               (usocket:socket-stream conn))))
                                     (write-sequence (%bytes (format nil "served~%")) tls)
                                     (close tls)))
                               (error () nil))
                          (ignore-errors (usocket:socket-close conn)))))))))
    (unwind-protect (prog1 (funcall port-fn (usocket:get-local-port listener))
                      (bt2:join-thread thread))
      (usocket:socket-close listener))))

(defun %s-client (port &rest options)
  (uiop:run-program
   (append (list "openssl" "s_client" "-connect" (format nil "127.0.0.1:~D" port)
                 "-cert" (uiop:native-namestring (%cert "server.crt"))
                 "-key" (uiop:native-namestring (%cert "server.key"))
                 "-ign_eof")
           options)
   :input nil :output :string :error-output :output :ignore-error-status t))

(deftest server-context-resumes-with-client-certificates
  (if (not (ignore-errors (uiop:run-program '("openssl" "version")) t))
      (skip "openssl not available")
      (dolist (version '("-tls1_2" "-tls1_3"))
        (%call-with-server-context
         (lambda (ctx)
           (uiop:with-temporary-file (:pathname session)
             (let ((file (uiop:native-namestring session)))
               (%serve-tls
                (lambda (port)
                  (ok (search "served" (%s-client port version "-sess_out" file))
                      (format nil "~A: first" version))
                  (let ((again (%s-client port version "-sess_in" file)))
                    (ok (search "served" again) (format nil "~A: again" version))
                    (ok (search "Reused, " again) (format nil "~A: resumed" version))))
                ctx 2))))
         :certificate (%cert "server.crt") :key (%cert "server.key")
         :client-ca (%cert "server.crt")))))
