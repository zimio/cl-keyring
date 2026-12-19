;;;; core.lisp -- the public API

(in-package #:cl-keyring)

(defvar *keyring* nil
  "The backend used by the API functions, once chosen.")

(defparameter *environment-variable* "CL_KEYRING_BACKEND"
  "Names the backend to use, bypassing detection.")

(defun set-keyring (backend)
  "Set the current keyring backend."
  (check-type backend keyring-backend)
  (setf *keyring* backend))

(defun get-keyring ()
  "Return the current keyring backend, detecting it if needed."
  (or *keyring* (init-backend)))

(defun get-all-keyrings (&key limit)
  "Return the usable backends, best first. LIMIT filters them."
  (let ((found '()))
    (dolist (class-name *backend-classes*)
      (multiple-value-bind (backend priority)
          (probe-backend class-name)
        (when (and backend (or (null limit) (funcall limit backend)))
          (push (cons priority backend) found))))
    (mapcar #'cdr (stable-sort (nreverse found) #'>
                               :key #'car))))

(defun load-named-backend (name)
  (let ((class-name
          (find name *backend-classes*
                :test #'string-equal
                :key (lambda (class-name)
                       (backend-name (make-instance class-name))))))
    (unless class-name
      (keyring-fail 'init-error "Unknown keyring backend ~S." name))
    (multiple-value-bind (backend reason) (probe-backend class-name)
      (or backend
          (keyring-fail 'init-error "Backend ~S is unusable: ~A"
                        name reason)))))

(defun detect-backend (limit)
  (let ((name (getenv *environment-variable*)))
    (cond (name (load-named-backend name))
          (t (or (first (get-all-keyrings :limit limit))
                 (make-instance 'fail-backend))))))

(defun init-backend (&key limit)
  "Detect and set the keyring. LIMIT filters the candidates."
  (set-keyring (detect-backend limit)))

(defun get-password (service username)
  "Return the password of USERNAME in SERVICE, or NIL."
  (check-type service string)
  (check-type username string)
  (backend-get-password (get-keyring) service username))

(defun set-password (service username password)
  "Store the PASSWORD of USERNAME in SERVICE."
  (check-type service string)
  (check-type username string)
  (check-type password string)
  (backend-set-password (get-keyring) service username password)
  nil)

(defun delete-password (service username)
  "Delete the password of USERNAME in SERVICE."
  (check-type service string)
  (check-type username string)
  (backend-delete-password (get-keyring) service username)
  nil)

(defun get-credential (service username)
  "Return a CREDENTIAL for SERVICE. USERNAME may be NIL."
  (check-type service string)
  (check-type username (or null string))
  (backend-get-credential (get-keyring) service username))
