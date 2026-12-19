;;;; fail.lisp -- the backend used when nothing else works

(in-package #:cl-keyring)

(defclass fail-backend (keyring-backend) ()
  (:documentation "Signals NO-KEYRING-ERROR on every use."))

(defmethod backend-name ((backend fail-backend))
  (declare (ignore backend))
  "fail")

(defmethod backend-priority ((backend fail-backend))
  (declare (ignore backend))
  0)

(defun no-keyring ()
  (keyring-fail 'no-keyring-error
                "No keyring backend is available on this system."))

(defmethod backend-get-password ((backend fail-backend)
                                 service username)
  (declare (ignore backend service username))
  (no-keyring))

(defmethod backend-set-password ((backend fail-backend)
                                 service username password)
  (declare (ignore backend service username password))
  (no-keyring))

(defmethod backend-delete-password ((backend fail-backend)
                                    service username)
  (declare (ignore backend service username))
  (no-keyring))
