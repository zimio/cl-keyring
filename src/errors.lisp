;;;; errors.lisp -- conditions signalled by the library

(in-package #:cl-keyring)

(define-condition keyring-error (error)
  ((message :initarg :message :initform nil
            :reader keyring-error-message))
  (:report (lambda (condition stream)
             (format stream "~A" (or (keyring-error-message condition)
                                     (type-of condition)))))
  (:documentation "Base class of the cl-keyring conditions."))

(define-condition password-set-error (keyring-error) ()
  (:documentation "The password could not be stored."))

(define-condition password-delete-error (keyring-error) ()
  (:documentation "The password could not be deleted."))

(define-condition init-error (keyring-error) ()
  (:documentation "The keyring could not be initialised."))

(define-condition keyring-locked (keyring-error) ()
  (:documentation "The keyring is locked and stayed locked."))

(define-condition no-keyring-error (keyring-error) ()
  (:documentation "There is no usable keyring backend."))

(defun keyring-fail (condition-type control &rest arguments)
  "Signal CONDITION-TYPE with a formatted message."
  (error condition-type
         :message (apply #'format nil control arguments)))
