;;;; cl-keyring.asd

(asdf:defsystem "cl-keyring"
  :description "Store passwords in the native system keyring."
  :long-description "Store and read passwords in the system keyring.
Secret Service (GNOME Keyring, KeePassXC...) and KWallet are reached
over D-Bus, implemented in pure Lisp.  The Windows Credential Manager
and the macOS Keychain are reached through CFFI."
  :version "0.1.0"
  :license "GPL-3.0"
  :depends-on ("uiop"
               ;; native calls only on Windows and macOS
               (:feature (:or :windows :win32 :darwin) "cffi")
               ;; unix sockets come from the SBCL contrib
               (:feature (:and :sbcl :unix (:not :darwin))
                (:require "sb-bsd-sockets")))
  :pathname "src/"
  :serial t
  :components ((:file "package")
               (:file "errors")
               (:file "util")
               (:file "credentials")
               (:file "backend")
               (:file "dbus"
                :if-feature (:and :sbcl :unix (:not :darwin)))
               (:module "backends"
                :serial t
                :components
                ((:file "fail")
                 (:file "memory")
                 (:file "secret-service"
                  :if-feature (:and :sbcl :unix (:not :darwin)))
                 (:file "kwallet"
                  :if-feature (:and :sbcl :unix (:not :darwin)))
                 (:file "windows"
                  :if-feature (:or :windows :win32))
                 (:file "macos"
                  :if-feature :darwin)))
               (:file "core")))
