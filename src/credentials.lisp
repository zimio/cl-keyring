;;;; credentials.lisp

(in-package #:cl-keyring)

(defstruct (credential (:constructor make-credential
                           (username password)))
  "A username and its password."
  username
  password)

(defmethod print-object ((credential credential) stream)
  ;; never print the password
  (print-unreadable-object (credential stream :type t)
    (format stream "~S" (credential-username credential))))
