;;;; memory.lisp -- passwords kept in memory, for tests

(in-package #:cl-keyring)

(defclass memory-backend (keyring-backend)
  ((table :initform (make-hash-table :test 'equal)
          :reader memory-table))
  (:documentation "Keeps passwords in this image only."))

(defmethod backend-name ((backend memory-backend))
  (declare (ignore backend))
  "memory")

(defmethod backend-priority ((backend memory-backend))
  (declare (ignore backend))
  0)

(defmethod backend-get-password ((backend memory-backend)
                                 service username)
  (values (gethash (cons service username) (memory-table backend))))

(defmethod backend-set-password ((backend memory-backend)
                                 service username password)
  (setf (gethash (cons service username) (memory-table backend))
        password)
  nil)

(defmethod backend-delete-password ((backend memory-backend)
                                    service username)
  (unless (remhash (cons service username) (memory-table backend))
    (keyring-fail 'password-delete-error "No such password!"))
  nil)
