(defsystem "cl-stack-ssl"
  :version "3.5.9.31"
  :description "OpenSSL native overlays for cl-stack; depends on stock cl+ssl"
  :author "Nikolai Matiushev"
  :license "MIT"
  ;; cl-stack-ssl/paths must load before cl+ssl: it tells cl+ssl which OpenSSL to open
  :depends-on ("cffi" "cl-stack-ssl/paths" "cl+ssl")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "internals")
               (:file "trust-rules")
               (:file "verify-rules")
               (:file "system-certs")
               (:file "image")
               (:file "ssl-io")
               (:file "handshake")
               (:file "tls-defaults")
               (:file "client-stream")
               (:file "server-context")
               (:file "setup"))
  :in-order-to ((test-op (test-op "cl-stack-ssl/tests")))
  :properties
  (:cl-repo
   (:cffi-libraries ("libssl" "libcrypto")
    :provides ("cl-stack-ssl")
    :overlays
                    ((:platform (:os "linux" :arch "amd64")
                      :layers ((:role "native-library"
                                :files (("lib/linux-amd64/libssl.so" . "libssl.so")
                                        ("lib/linux-amd64/libcrypto.so" . "libcrypto.so")))))
                     (:platform (:os "linux" :arch "arm64")
                      :layers ((:role "native-library"
                                :files (("lib/linux-arm64/libssl.so" . "libssl.so")
                                        ("lib/linux-arm64/libcrypto.so" . "libcrypto.so")))))
                     (:platform (:os "darwin" :arch "arm64")
                      :layers ((:role "native-library"
                                :files (("lib/darwin-arm64/libssl.dylib" . "libssl.dylib")
                                        ("lib/darwin-arm64/libcrypto.dylib" . "libcrypto.dylib")))))
                     (:platform (:os "darwin" :arch "amd64")
                      :layers ((:role "native-library"
                                :files (("lib/darwin-amd64/libssl.dylib" . "libssl.dylib")
                                        ("lib/darwin-amd64/libcrypto.dylib" . "libcrypto.dylib")))))
                     (:platform (:os "windows" :arch "amd64")
                      :layers ((:role "native-library"
                                :files (("lib/windows-amd64/libssl-3-x64.dll" . "libssl-3-x64.dll")
                                        ("lib/windows-amd64/libcrypto-3-x64.dll" . "libcrypto-3-x64.dll")))))))))

(defsystem "cl-stack-ssl/paths"
  :description "Points cl+ssl at the overlay OpenSSL; loaded before cl+ssl"
  :depends-on ("cffi" "cl+ssl/config")
  :pathname "src"
  :components ((:file "paths")))

(defsystem "cl-stack-ssl/rules"
  :description "cl-stack-ssl's rules as policies (#81, #84) and the generator of their plain-CL form in src/; tests only, cl-stack-ssl does not load it"
  :depends-on ("cl-stack-ssl" (:version "policy-protocol" "0.8.1"))
  :pathname "rules"
  :serial t
  :components ((:file "trust-settings")
               (:file "verify-mode")
               (:file "generate")))

(defsystem "cl-stack-ssl/tests"
  :depends-on ("cl-stack-ssl" "cl-stack-ssl/rules" (:version "logic-backend-datalog" "0.8.1") (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") "usocket" "bordeaux-threads" "trivial-gray-streams")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "system-certs-test")
               (:file "trust-settings-test")
               (:file "verify-mode-test")
               (:file "image-test")
               (:file "ssl-io-test")
               (:file "handshake-test")
               (:file "tls-defaults-test")
               (:file "encoder-test")
               (:file "reload-test")
               (:file "lisp-bio-test")
               (:file "client-stream-test")
               (:file "server-context-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
