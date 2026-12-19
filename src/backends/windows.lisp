;;;; windows.lisp -- Windows Credential Manager through CFFI

(in-package #:cl-keyring)

(cffi:define-foreign-library advapi32
  (:windows "Advapi32.dll"))

(cffi:define-foreign-library kernel32
  (:windows "Kernel32.dll"))

(cffi:use-foreign-library advapi32)
(cffi:use-foreign-library kernel32)

(cffi:defcstruct filetime
  (low :uint32)
  (high :uint32))

(cffi:defcstruct credential-w
  (flags :uint32)
  (type :uint32)
  (target-name :pointer)
  (comment :pointer)
  (last-written (:struct filetime))
  (blob-size :uint32)
  (blob :pointer)
  (persist :uint32)
  (attribute-count :uint32)
  (attributes :pointer)
  (target-alias :pointer)
  (user-name :pointer))

(cffi:defcfun ("CredReadW" %cred-read) :int
  (target :pointer) (type :uint32) (flags :uint32) (out :pointer))

(cffi:defcfun ("CredWriteW" %cred-write) :int
  (credential :pointer) (flags :uint32))

(cffi:defcfun ("CredDeleteW" %cred-delete) :int
  (target :pointer) (type :uint32) (flags :uint32))

(cffi:defcfun ("CredFree" %cred-free) :void
  (buffer :pointer))

(cffi:defcfun ("GetLastError" %get-last-error) :uint32)

(defconstant +cred-type-generic+ 1)
(defconstant +cred-persist-enterprise+ 3)
(defconstant +error-not-found+ 1168)
(defconstant +max-blob-size+ 2560)

(defclass windows-backend (keyring-backend)
  ()
  (:documentation "Windows Credential Manager."))

(register-backend 'windows-backend)

(defmethod backend-name ((backend windows-backend))
  (declare (ignore backend))
  "windows")

(defmethod backend-priority ((backend windows-backend))
  (declare (ignore backend))
  5)

;;; Foreign strings

(defmacro with-wide-string ((variable string) &body body)
  "Bind VARIABLE to a NUL terminated UTF-16 copy of STRING."
  (let ((octets (gensym "OCTETS"))
        (index (gensym "INDEX")))
    `(let ((,octets (string-to-utf16le ,string)))
       (cffi:with-foreign-object (,variable :uint8
                                            (+ 2 (length ,octets)))
         (dotimes (,index (length ,octets))
           (setf (cffi:mem-aref ,variable :uint8 ,index)
                 (aref ,octets ,index)))
         (setf (cffi:mem-aref ,variable :uint8 (length ,octets)) 0
               (cffi:mem-aref ,variable :uint8
                              (1+ (length ,octets))) 0)
         ,@body))))

(defun wide-string-at (pointer)
  (let ((octets (loop for i from 0
                      for unit = (cffi:mem-aref pointer :uint16 i)
                      until (zerop unit)
                      collect (ldb (byte 8 0) unit)
                      collect (ldb (byte 8 8) unit))))
    (utf16le-to-string (coerce octets 'octets))))

(defun foreign-octets (pointer length)
  (let ((octets (make-octets length)))
    (dotimes (i length octets)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 i)))))

;;; Credential Manager calls

(defun decode-blob (octets)
  "Decode a credential blob, UTF-16 first and UTF-8 otherwise."
  (handler-case (utf16le-to-string octets)
    (encoding-error () (utf8-to-string octets))))

(defun wincred-read (target)
  "Return the user name and password stored under TARGET."
  (with-wide-string (wide-target target)
    (cffi:with-foreign-object (out :pointer)
      (cond
        ((zerop (%cred-read wide-target +cred-type-generic+ 0 out))
         (let ((code (%get-last-error)))
           (unless (= code +error-not-found+)
             (keyring-fail 'keyring-error
                           "CredRead failed (error ~D)." code))
           nil))
        (t
         (let ((credential (cffi:mem-ref out :pointer)))
           (unwind-protect
                (flet ((slot (name)
                         (cffi:foreign-slot-value
                          credential '(:struct credential-w) name)))
                  (cons (wide-string-at (slot 'user-name))
                        (decode-blob
                         (foreign-octets (slot 'blob)
                                         (slot 'blob-size)))))
             (%cred-free credential))))))))

(defun wincred-write (target username password)
  (let ((blob (string-to-utf16le password)))
    (when (> (length blob) +max-blob-size+)
      (keyring-fail 'password-set-error "The password is too long."))
    (with-wide-string (wide-target target)
      (with-wide-string (wide-user username)
        (with-wide-string (wide-comment "Stored using cl-keyring")
          (cffi:with-foreign-objects
              ((credential '(:struct credential-w))
               (data :uint8 (max 1 (length blob))))
            (dotimes (i (cffi:foreign-type-size
                         '(:struct credential-w)))
              (setf (cffi:mem-aref credential :uint8 i) 0))
            (dotimes (i (length blob))
              (setf (cffi:mem-aref data :uint8 i) (aref blob i)))
            (flet ((set-slot (name value)
                     (setf (cffi:foreign-slot-value
                            credential '(:struct credential-w) name)
                           value)))
              (set-slot 'type +cred-type-generic+)
              (set-slot 'target-name wide-target)
              (set-slot 'comment wide-comment)
              (set-slot 'blob-size (length blob))
              (set-slot 'blob data)
              (set-slot 'persist +cred-persist-enterprise+)
              (set-slot 'user-name wide-user))
            (when (zerop (%cred-write credential 0))
              (keyring-fail 'password-set-error
                            "CredWrite failed (error ~D)."
                            (%get-last-error)))))))))

(defun wincred-delete (target)
  (with-wide-string (wide-target target)
    (when (zerop (%cred-delete wide-target +cred-type-generic+ 0))
      (let ((code (%get-last-error)))
        (unless (= code +error-not-found+)
          (keyring-fail 'password-delete-error
                        "CredDelete failed (error ~D)." code))))))

;;; Protocol
;;; A service name holds one user.  When a second user shows up,
;;; the first moves to the target "username@service".

(defun compound-name (username service)
  (format nil "~A@~A" username service))

(defun resolve-credential (service username)
  (let ((found (wincred-read service)))
    (if (and found (or (null username) (string= (car found) username)))
        found
        (when username
          (wincred-read (compound-name username service))))))

(defmethod backend-get-password ((backend windows-backend)
                                 service username)
  (cdr (resolve-credential service username)))

(defmethod backend-get-credential ((backend windows-backend)
                                   service username)
  (let ((found (resolve-credential service username)))
    (when found
      (make-credential (car found) (cdr found)))))

(defmethod backend-set-password ((backend windows-backend)
                                 service username password)
  (let ((existing (wincred-read service)))
    (when (and existing (string/= (car existing) username))
      (wincred-write (compound-name (car existing) service)
                     (car existing) (cdr existing)))
    (wincred-write service username password)))

(defmethod backend-delete-password ((backend windows-backend)
                                    service username)
  (let ((deleted nil))
    (dolist (target (list service (compound-name username service)))
      (let ((existing (wincred-read target)))
        (when (and existing (string= (car existing) username))
          (wincred-delete target)
          (setf deleted t))))
    (unless deleted
      (keyring-fail 'password-delete-error "No such password!"))))
