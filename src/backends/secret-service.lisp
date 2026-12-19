;;;; secret-service.lisp -- freedesktop.org Secret Service
;;;; (GNOME Keyring, KeePassXC, KDE ksecretd...)

(in-package #:cl-keyring)

(defparameter *ss-bus-name* "org.freedesktop.secrets")
(defparameter *ss-path* "/org/freedesktop/secrets")
(defparameter *ss-service* "org.freedesktop.Secret.Service")
(defparameter *ss-collection* "org.freedesktop.Secret.Collection")
(defparameter *ss-item* "org.freedesktop.Secret.Item")
(defparameter *ss-session* "org.freedesktop.Secret.Session")
(defparameter *ss-prompt* "org.freedesktop.Secret.Prompt")
(defparameter *ss-properties* "org.freedesktop.DBus.Properties")
(defparameter *ss-content-type* "text/plain; charset=utf-8")

(defclass secret-service-backend (keyring-backend)
  ((application :initarg :application :initform "cl-keyring"
                :accessor secret-service-application))
  (:documentation "Secret Service, reached over D-Bus."))

(register-backend 'secret-service-backend)

(defmethod backend-name ((backend secret-service-backend))
  (declare (ignore backend))
  "secret-service")

(defmethod backend-priority ((backend secret-service-backend))
  (declare (ignore backend))
  (handler-case
      (with-session-bus (bus)
        (if (bus-name-available-p bus *ss-bus-name*)
            5
            (values nil "The Secret Service is not running.")))
    (dbus-failure (condition)
      (values nil (princ-to-string condition)))))

;;; Helpers

(defun ss-call (bus path interface member
                &key (signature "") arguments)
  (dbus-call bus *ss-bus-name* path interface member
               :signature signature :arguments arguments))

(defun ss-open-session (bus)
  (second (ss-call bus *ss-path* *ss-service* "OpenSession"
                   :signature "sv"
                   :arguments (list "plain" (make-variant "s" "")))))

(defun ss-close-session (bus session)
  (ignore-errors
   (ss-call bus session *ss-session* "Close")))

(defun ss-property (bus path interface name)
  (variant-value
   (first (ss-call bus path *ss-properties* "Get"
                   :signature "ss"
                   :arguments (list interface name)))))

(defun ss-handle-prompt (bus prompt)
  "Run PROMPT if any, signal KEYRING-LOCKED if dismissed."
  (unless (string= prompt "/")
    (dbus-call bus "org.freedesktop.DBus" "/org/freedesktop/DBus"
                 "org.freedesktop.DBus" "AddMatch"
                 :signature "s"
                 :arguments
                 (list (format nil "type='signal',interface='~A',~
                                    member='Completed',path='~A'"
                               *ss-prompt* prompt)))
    (ss-call bus prompt *ss-prompt* "Prompt"
             :signature "s" :arguments (list ""))
    (destructuring-bind (dismissed result)
        (wait-for-signal bus prompt *ss-prompt* "Completed")
      (when dismissed
        (keyring-fail 'keyring-locked "The prompt was dismissed."))
      result)))

(defun ss-unlock (bus path interface)
  "Make sure the collection or item at PATH is unlocked."
  (when (ss-property bus path interface "Locked")
    (ss-handle-prompt
     bus (second (ss-call bus *ss-path* *ss-service* "Unlock"
                          :signature "ao"
                          :arguments (list (list path)))))
    (when (ss-property bus path interface "Locked")
      (keyring-fail 'keyring-locked "Failed to unlock ~A." path))))

(defun ss-default-collection (bus)
  (let ((path (first (ss-call bus *ss-path* *ss-service*
                              "ReadAlias" :signature "s"
                              :arguments (list "default")))))
    (when (string= path "/")
      (keyring-fail 'init-error
                    "The Secret Service has no default collection."))
    (ss-unlock bus path *ss-collection*)
    path))

(defun ss-query (service username)
  (append (list (cons "service" service))
          (when username (list (cons "username" username)))))

(defun ss-search (bus collection service username)
  (first (ss-call bus collection *ss-collection* "SearchItems"
                  :signature "a{ss}"
                  :arguments (list (ss-query service username)))))

(defun ss-secret (session password)
  (list session (make-octets 0) (string-to-utf8 password)
        *ss-content-type*))

(defun ss-read-item (bus session item)
  (ss-unlock bus item *ss-item*)
  (let ((secret (first (ss-call bus item *ss-item* "GetSecret"
                                :signature "o"
                                :arguments (list session)))))
    (utf8-to-string (third secret))))

(defun ss-item-username (bus item)
  (cdr (assoc "username"
              (ss-property bus item *ss-item* "Attributes")
              :test #'string=)))

(defmacro with-secret-service ((bus session collection) &body body)
  "Run BODY with a connection, session and default collection."
  `(with-session-bus (,bus)
     (let ((,session (ss-open-session ,bus)))
       (unwind-protect
            (let ((,collection (ss-default-collection ,bus)))
              (declare (ignorable ,collection))
              ,@body)
         (ss-close-session ,bus ,session)))))

(defmacro with-dbus-errors ((condition-type) &body body)
  "Turn D-Bus failures in BODY into CONDITION-TYPE."
  `(handler-case (progn ,@body)
     (dbus-failure (condition)
       (keyring-fail ,condition-type "~A" condition))))

;;; Protocol

(defmethod backend-get-password ((backend secret-service-backend)
                                 service username)
  (with-dbus-errors ('keyring-error)
    (with-secret-service (bus session collection)
      (let ((item (first (ss-search bus collection service
                                    username))))
        (when item
          (ss-read-item bus session item))))))

(defmethod backend-get-credential ((backend secret-service-backend)
                                   service username)
  (with-dbus-errors ('keyring-error)
    (with-secret-service (bus session collection)
      (let ((item (first (ss-search bus collection service
                                    username))))
        (when item
          (make-credential (or username
                               (ss-item-username bus item))
                           (ss-read-item bus session item)))))))

(defmethod backend-set-password ((backend secret-service-backend)
                                 service username password)
  (with-dbus-errors ('password-set-error)
    (with-secret-service (bus session collection)
      (let ((item (first (ss-search bus collection service
                                    username)))
            (secret (ss-secret session password)))
        (cond (item
               (ss-unlock bus item *ss-item*)
               (ss-call bus item *ss-item* "SetSecret"
                        :signature "(oayays)"
                        :arguments (list secret)))
              (t
               (let ((properties
                       (list (cons (format nil "~A.Label" *ss-item*)
                                   (make-variant
                                    "s"
                                    (format nil "Password for '~A' on '~A'"
                                            username service)))
                             (cons (format nil "~A.Attributes" *ss-item*)
                                   (make-variant
                                    "a{ss}"
                                    (cons (cons "application"
                                                (secret-service-application
                                                 backend))
                                          (ss-query service
                                                    username)))))))
                 (ss-handle-prompt
                  bus
                  (second (ss-call bus collection *ss-collection*
                                   "CreateItem"
                                   :signature "a{sv}(oayays)b"
                                   :arguments (list properties secret
                                                    nil)))))))))))

(defmethod backend-delete-password ((backend secret-service-backend)
                                    service username)
  (with-dbus-errors ('password-delete-error)
    (with-secret-service (bus session collection)
      (let ((item (first (ss-search bus collection service
                                    username))))
        (unless item
          (keyring-fail 'password-delete-error "No such password!"))
        (ss-unlock bus item *ss-item*)
        (ss-handle-prompt
         bus (first (ss-call bus item *ss-item* "Delete")))))))
