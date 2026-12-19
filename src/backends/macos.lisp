;;;; macos.lisp -- macOS Keychain through CFFI

(in-package #:cl-keyring)

(cffi:define-foreign-library core-foundation
  (:darwin (:framework "CoreFoundation")))

(cffi:define-foreign-library security
  (:darwin (:framework "Security")))

(cffi:use-foreign-library core-foundation)
(cffi:use-foreign-library security)

(cffi:defcfun ("CFStringCreateWithBytes" %cf-string-create) :pointer
  (allocator :pointer) (bytes :pointer) (size :long)
  (encoding :uint32) (external :uchar))

(cffi:defcfun ("CFDataCreate" %cf-data-create) :pointer
  (allocator :pointer) (bytes :pointer) (size :long))

(cffi:defcfun ("CFDataGetLength" %cf-data-length) :long
  (data :pointer))

(cffi:defcfun ("CFDataGetBytePtr" %cf-data-bytes) :pointer
  (data :pointer))

(cffi:defcfun ("CFDictionaryCreate" %cf-dictionary-create) :pointer
  (allocator :pointer) (keys :pointer) (vals :pointer)
  (size :long) (key-callbacks :pointer) (value-callbacks :pointer))

(cffi:defcfun ("CFRelease" %cf-release) :void
  (object :pointer))

(cffi:defcfun ("SecItemAdd" %sec-item-add) :int32
  (attributes :pointer) (result :pointer))

(cffi:defcfun ("SecItemCopyMatching" %sec-item-copy) :int32
  (query :pointer) (result :pointer))

(cffi:defcfun ("SecItemDelete" %sec-item-delete) :int32
  (query :pointer))

(defconstant +utf8-encoding+ #x08000100)
(defconstant +status-denied+ -128)
(defconstant +status-not-found+ -25300)
(defconstant +status-auth-failed+ -25293)
(defconstant +status-plist-missing+ -67030)

(defclass macos-backend (keyring-backend)
  ()
  (:documentation "The macOS Keychain."))

(register-backend 'macos-backend)

(defmethod backend-name ((backend macos-backend))
  (declare (ignore backend))
  "macos")

(defmethod backend-priority ((backend macos-backend))
  (declare (ignore backend))
  (if (cffi:foreign-symbol-pointer "SecItemAdd")
      5
      (values nil "The Security framework is unavailable.")))

;;; Core Foundation objects

(defun foreign-octets (pointer length)
  (let ((octets (make-octets length)))
    (dotimes (i length octets)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 i)))))

(defmacro with-foreign-octets ((variable octets) &body body)
  "Bind VARIABLE to a foreign copy of the vector OCTETS."
  (let ((source (gensym "SOURCE"))
        (index (gensym "INDEX")))
    `(let ((,source ,octets))
       (cffi:with-foreign-object (,variable :uint8
                                            (max 1 (length ,source)))
         (dotimes (,index (length ,source))
           (setf (cffi:mem-aref ,variable :uint8 ,index)
                 (aref ,source ,index)))
         ,@body))))

(defun cf-constant (name)
  "Return the value of the global constant NAME."
  (let ((address (cffi:foreign-symbol-pointer name)))
    (unless address
      (keyring-fail 'keyring-error "Missing symbol ~A." name))
    (cffi:mem-ref address :pointer)))

(defun cf-data (octets)
  (with-foreign-octets (buffer octets)
    (%cf-data-create (cffi:null-pointer) buffer (length octets))))

(defun cf-string (string)
  (let ((octets (string-to-utf8 string)))
    (with-foreign-octets (buffer octets)
      (%cf-string-create (cffi:null-pointer) buffer (length octets)
                         +utf8-encoding+ 0))))

(defun cf-value (value)
  "Return a CF object for VALUE and whether we must release it."
  (etypecase value
    (string (values (cf-string value) t))
    (octets (values (cf-data value) t))
    (keyword (values (cf-constant "kCFBooleanTrue") nil))
    (cons (values (cf-constant (second value)) nil))))

(defun call-with-query (items function)
  "Call FUNCTION with a CFDictionary built from ITEMS."
  (let ((size (length items))
        (owned '())
        (dictionary nil))
    (cffi:with-foreign-objects ((keys :pointer size)
                                (vals :pointer size))
      (unwind-protect
           (progn
             (loop for (key . value) in items
                   for i from 0
                   do (setf (cffi:mem-aref keys :pointer i)
                            (cf-constant key))
                      (multiple-value-bind (object ours)
                          (cf-value value)
                        (when ours (push object owned))
                        (setf (cffi:mem-aref vals :pointer i)
                              object)))
             (setf dictionary
                   (%cf-dictionary-create
                    (cffi:null-pointer) keys vals size
                    (cffi:foreign-symbol-pointer
                     "kCFTypeDictionaryKeyCallBacks")
                    (cffi:foreign-symbol-pointer
                     "kCFTypeDictionaryValueCallBacks")))
             (funcall function dictionary))
        (when dictionary (%cf-release dictionary))
        (mapc #'%cf-release owned)))))

(defun generic-password-query (service username &rest more)
  (append (list (cons "kSecClass"
                      '(:constant "kSecClassGenericPassword"))
                (cons "kSecAttrService" service)
                (cons "kSecAttrAccount" username))
          more))

;;; Keychain calls

(defun signal-status (condition-type action status)
  (cond ((= status +status-denied+)
         (keyring-fail 'keyring-locked
                       "Can't ~A: keychain access denied." action))
        ((or (= status +status-auth-failed+)
             (= status +status-plist-missing+))
         (keyring-fail condition-type
                       "Can't ~A: sign the executable (~D)."
                       action status))
        (t (keyring-fail condition-type "Can't ~A (OSStatus ~D)."
                         action status))))

(defun keychain-find (service username)
  (cffi:with-foreign-object (result :pointer)
    (setf (cffi:mem-ref result :pointer) (cffi:null-pointer))
    (let ((status
            (call-with-query
             (generic-password-query
              service username
              (cons "kSecMatchLimit"
                    '(:constant "kSecMatchLimitOne"))
              (cons "kSecReturnData" :true))
             (lambda (query) (%sec-item-copy query result)))))
      (cond ((zerop status)
             (let ((data (cffi:mem-ref result :pointer)))
               (unwind-protect
                    (utf8-to-string
                     (foreign-octets (%cf-data-bytes data)
                                     (%cf-data-length data)))
                 (%cf-release data))))
            ((= status +status-not-found+) nil)
            (t (signal-status 'keyring-error "get the password"
                              status))))))

(defun keychain-delete (service username)
  "Delete the entry and return the OSStatus."
  (call-with-query (generic-password-query service username)
                   #'%sec-item-delete))

(defun keychain-add (service username password)
  (call-with-query
   (generic-password-query
    service username
    (cons "kSecValueData" (string-to-utf8 password)))
   (lambda (query) (%sec-item-add query (cffi:null-pointer)))))

;;; Protocol

(defmethod backend-get-password ((backend macos-backend)
                                 service username)
  (keychain-find service username))

(defmethod backend-set-password ((backend macos-backend)
                                 service username password)
  (let ((status (keychain-delete service username)))
    (unless (or (zerop status) (= status +status-not-found+))
      (signal-status 'password-set-error "replace the password"
                     status)))
  (let ((status (keychain-add service username password)))
    (unless (zerop status)
      (signal-status 'password-set-error "store the password"
                     status))))

(defmethod backend-delete-password ((backend macos-backend)
                                    service username)
  (let ((status (keychain-delete service username)))
    (unless (zerop status)
      (signal-status 'password-delete-error "delete the password"
                     status))))
