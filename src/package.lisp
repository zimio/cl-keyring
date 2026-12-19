;;;; package.lisp

(defpackage #:cl-keyring.util
  (:use #:cl)
  (:documentation "Small text and string helpers shared by the whole system.")
  (:export #:octets
           #:make-octets
           #:encoding-error
           #:string-to-utf8
           #:utf8-to-string
           #:string-to-utf16le
           #:utf16le-to-string
           #:split-string
           #:getenv))

(defpackage #:cl-keyring.dbus
  (:use #:cl #:cl-keyring.util)
  (:documentation "A minimal D-Bus client written in pure Lisp (SBCL, unix).")
  (:export #:connect-session-bus
           #:disconnect
           #:with-session-bus
           #:dbus-call
           #:wait-for-signal
           #:bus-name-available-p
           #:make-variant
           #:variant
           #:variant-signature
           #:variant-value
           #:dbus-failure
           #:dbus-connection-error
           #:dbus-error
           #:dbus-error-name
           #:dbus-error-message))

(defpackage #:cl-keyring
  (:use #:cl #:cl-keyring.util #:cl-keyring.dbus)
  (:nicknames #:keyring)
  (:documentation "Store and access passwords using the native system keyring.")
  (:export
   ;; Public API
   #:get-password
   #:set-password
   #:delete-password
   #:get-credential
   #:get-keyring
   #:set-keyring
   #:get-all-keyrings
   #:init-backend
   ;; Credentials
   #:credential
   #:make-credential
   #:credential-username
   #:credential-password
   ;; Conditions
   #:keyring-error
   #:keyring-error-message
   #:password-set-error
   #:password-delete-error
   #:init-error
   #:keyring-locked
   #:no-keyring-error
   ;; Backend protocol
   #:keyring-backend
   #:backend-name
   #:backend-priority
   #:backend-get-password
   #:backend-set-password
   #:backend-delete-password
   #:backend-get-credential
   #:register-backend
   ;; Bundled backends
   #:memory-backend
   #:fail-backend
   #:secret-service-backend
   #:kwallet-backend
   #:kwallet5-backend
   #:kwallet6-backend
   #:windows-backend
   #:macos-backend))
