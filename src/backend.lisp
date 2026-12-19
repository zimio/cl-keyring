;;;; backend.lisp -- the protocol every backend implements

(in-package #:cl-keyring)

(defclass keyring-backend ()
  ()
  (:documentation "Base class of all keyring backends."))

(defgeneric backend-name (backend)
  (:documentation "Short name used to select the backend."))

(defgeneric backend-priority (backend)
  (:documentation "A number if usable here, else NIL and a reason."))

(defgeneric backend-get-password (backend service username)
  (:documentation "Return the password, or NIL when there is none."))

(defgeneric backend-set-password (backend service username password)
  (:documentation "Store PASSWORD for USERNAME in SERVICE."))

(defgeneric backend-delete-password (backend service username)
  (:documentation "Delete the password for USERNAME in SERVICE."))

(defgeneric backend-get-credential (backend service username)
  (:documentation "Return a CREDENTIAL, or NIL when there is none.")
  (:method ((backend keyring-backend) service username)
    (when username
      (let ((password (backend-get-password backend service
                                            username)))
        (when password
          (make-credential username password))))))

(defmethod backend-name ((backend keyring-backend))
  (string-downcase (symbol-name (class-name (class-of backend)))))

(defmethod print-object ((backend keyring-backend) stream)
  (print-unreadable-object (backend stream :type t)
    (format stream "~A" (backend-name backend))))

;;; Backends that automatic detection considers

(defvar *backend-classes* '()
  "Names of the backend classes that detection considers.")

(defun register-backend (class-name)
  "Make detection consider the backend class CLASS-NAME."
  (pushnew class-name *backend-classes*)
  class-name)

(defun probe-backend (class-name)
  "Return an instance and its priority, or NIL and the reason."
  (let ((backend (make-instance class-name)))
    (multiple-value-bind (priority reason)
        (backend-priority backend)
      (if priority
          (values backend priority)
          (values nil reason)))))
