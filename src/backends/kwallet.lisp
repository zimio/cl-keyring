;;;; kwallet.lisp -- KDE Wallet over D-Bus

(in-package #:cl-keyring)

(defparameter *kwallet-interface* "org.kde.KWallet")

(defclass kwallet-backend (keyring-backend)
  ((bus-name :initarg :bus-name :initform "org.kde.kwalletd5"
             :reader kwallet-bus-name)
   (object-path :initarg :object-path
                :initform "/modules/kwalletd5"
                :reader kwallet-object-path)
   (bonus :initarg :bonus :initform 0 :reader kwallet-bonus)
   (application :initarg :application :initform "cl-keyring"
                :accessor kwallet-application))
  (:documentation "KDE Wallet 5, reached over D-Bus."))

(defclass kwallet5-backend (kwallet-backend) ()
  (:documentation "KDE Wallet 5."))

(defclass kwallet6-backend (kwallet-backend)
  ()
  (:default-initargs :bus-name "org.kde.kwalletd6"
                     :object-path "/modules/kwalletd6"
                     :bonus 1/100)
  (:documentation "KDE Wallet 6."))

(register-backend 'kwallet5-backend)
(register-backend 'kwallet6-backend)

(defmethod backend-name ((backend kwallet5-backend))
  (declare (ignore backend))
  "kwallet5")

(defmethod backend-name ((backend kwallet6-backend))
  (declare (ignore backend))
  "kwallet6")

(defun kde-desktop-p ()
  (let ((desktop (getenv "XDG_CURRENT_DESKTOP")))
    (and desktop
         (member "KDE" (split-string desktop #\:) :test #'string=)
         t)))

(defmethod backend-priority ((backend kwallet-backend))
  (handler-case
      (with-session-bus (bus)
        ;; never start KWallet behind the back of a non-KDE user
        (if (bus-name-available-p bus (kwallet-bus-name backend)
                                  :activatable (kde-desktop-p))
            (+ (if (kde-desktop-p) 51/10 49/10)
               (kwallet-bonus backend))
            (values nil "The KWallet daemon is not running.")))
    (dbus-failure (condition)
      (values nil (princ-to-string condition)))))

;;; Helpers

(defun kw-call (backend bus member &key (signature "") arguments)
  (first (dbus-call bus (kwallet-bus-name backend)
                      (kwallet-object-path backend)
                      *kwallet-interface* member
                      :signature signature :arguments arguments)))

(defun kw-open (backend bus)
  "Open the network wallet, return its handle or NIL."
  (let ((handle (kw-call backend bus "open"
                         :signature "sxs"
                         :arguments
                         (list (kw-call backend bus "networkWallet")
                               0 (kwallet-application backend)))))
    (and (>= handle 0) handle)))

(defun kw-entry (backend bus member handle service username)
  (kw-call backend bus member :signature "isss"
           :arguments (list handle service username
                            (kwallet-application backend))))

(defmacro with-kwallet ((backend bus handle condition-type)
                        &body body)
  "Run BODY with an open wallet HANDLE."
  `(handler-case
       (with-session-bus (,bus)
         (let ((,handle (kw-open ,backend ,bus)))
           (unless ,handle
             (keyring-fail ,condition-type "Cancelled by user."))
           ,@body))
     (dbus-failure (condition)
       (keyring-fail 'init-error "Failed to use KWallet: ~A"
                     condition))))

;;; Protocol

(defmethod backend-get-password ((backend kwallet-backend)
                                 service username)
  (with-kwallet (backend bus handle 'keyring-locked)
    (when (kw-entry backend bus "hasEntry" handle service username)
      (kw-entry backend bus "readPassword" handle service
                username))))

(defmethod backend-get-credential ((backend kwallet-backend)
                                   service username)
  (if username
      (call-next-method)
      (with-kwallet (backend bus handle 'keyring-locked)
        (let ((found (first (kw-call backend bus "entryList"
                                     :signature "iss"
                                     :arguments
                                     (list handle service
                                           (kwallet-application
                                            backend))))))
          (when found
            (make-credential found
                             (kw-entry backend bus "readPassword"
                                       handle service found)))))))

(defmethod backend-set-password ((backend kwallet-backend)
                                 service username password)
  (with-kwallet (backend bus handle 'password-set-error)
    (let ((status (kw-call backend bus "writePassword"
                           :signature "issss"
                           :arguments
                           (list handle service username password
                                 (kwallet-application backend)))))
      (unless (zerop status)
        (keyring-fail 'password-set-error
                      "KWallet refused the password (~D)." status)))))

(defmethod backend-delete-password ((backend kwallet-backend)
                                    service username)
  (with-kwallet (backend bus handle 'password-delete-error)
    (unless (kw-entry backend bus "hasEntry" handle service username)
      (keyring-fail 'password-delete-error "Password not found."))
    (kw-entry backend bus "removeEntry" handle service username)))
