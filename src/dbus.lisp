;;;; dbus.lisp -- a minimal D-Bus client in pure Lisp

(in-package #:cl-keyring.dbus)

;;; Conditions

(define-condition dbus-failure (error) ()
  (:documentation "Base class of the D-Bus conditions."))

(define-condition dbus-connection-error (dbus-failure)
  ((message :initarg :message :reader connection-error-message))
  (:report (lambda (condition stream)
             (format stream "D-Bus connection error: ~A"
                     (connection-error-message condition)))))

(define-condition dbus-error (dbus-failure)
  ((name :initarg :name :reader dbus-error-name)
   (message :initarg :message :initform nil
            :reader dbus-error-message))
  (:report (lambda (condition stream)
             (format stream "D-Bus error ~A: ~A"
                     (dbus-error-name condition)
                     (dbus-error-message condition)))))

(defun connection-fail (control &rest arguments)
  (error 'dbus-connection-error
         :message (apply #'format nil control arguments)))

;;; Values

(defstruct (variant (:constructor make-variant (signature value)))
  "A value tagged with its D-Bus signature."
  signature
  value)

;;; Signatures

(defun complete-type-end (signature start)
  "Return the index after the single type starting at START."
  (case (char signature start)
    (#\a (complete-type-end signature (1+ start)))
    (#\( (container-end signature (1+ start) #\)))
    (#\{ (container-end signature (1+ start) #\}))
    (t (1+ start))))

(defun container-end (signature start close)
  (loop with index = start
        until (char= (char signature index) close)
        do (setf index (complete-type-end signature index))
        finally (return (1+ index))))

(defun split-types (signature)
  "Split SIGNATURE into its single complete types."
  (loop with start = 0
        while (< start (length signature))
        collect (let ((end (complete-type-end signature start)))
                  (prog1 (subseq signature start end)
                    (setf start end)))))

(defun inner-types (type)
  "Return the member types of a struct or dict entry type."
  (split-types (subseq type 1 (1- (length type)))))

(defun type-alignment (type)
  (ecase (char type 0)
    ((#\y #\g #\v) 1)
    ((#\n #\q) 2)
    ((#\b #\i #\u #\s #\o #\a) 4)
    ((#\x #\t #\( #\{) 8)))

;;; Marshalling

(defun make-buffer ()
  (make-array 128 :element-type '(unsigned-byte 8)
                  :adjustable t :fill-pointer 0))

(defun buffer-align (buffer boundary)
  (loop until (zerop (mod (fill-pointer buffer) boundary))
        do (vector-push-extend 0 buffer)))

(defun put-uint (buffer value size)
  (buffer-align buffer size)
  (dotimes (i size)
    (vector-push-extend (ldb (byte 8 (* 8 i)) value) buffer)))

(defun put-octets (buffer octets)
  (loop for octet across octets
        do (vector-push-extend octet buffer)))

(defun put-string (buffer string length-size)
  (let ((octets (string-to-utf8 string)))
    (put-uint buffer (length octets) length-size)
    (put-octets buffer octets)
    (vector-push-extend 0 buffer)))

(defun put-array (buffer element-type value)
  (buffer-align buffer 4)
  (let ((length-position (fill-pointer buffer)))
    (put-uint buffer 0 4)
    (buffer-align buffer (type-alignment element-type))
    (let ((start (fill-pointer buffer)))
      (if (and (string= element-type "y")
               (typep value '(vector (unsigned-byte 8))))
          (put-octets buffer value)
          (map nil (lambda (element)
                     (put-value buffer element-type element))
               value))
      (let ((length (- (fill-pointer buffer) start)))
        (dotimes (i 4)
          (setf (aref buffer (+ length-position i))
                (ldb (byte 8 (* 8 i)) length)))))))

(defun put-value (buffer type value)
  "Append VALUE of the single complete TYPE to BUFFER."
  (ecase (char type 0)
    (#\y (vector-push-extend value buffer))
    (#\b (put-uint buffer (if value 1 0) 4))
    ((#\n #\q) (put-uint buffer (ldb (byte 16 0) value) 2))
    ((#\i #\u) (put-uint buffer (ldb (byte 32 0) value) 4))
    ((#\x #\t) (put-uint buffer (ldb (byte 64 0) value) 8))
    ((#\s #\o) (put-string buffer value 4))
    (#\g (put-string buffer value 1))
    (#\a (put-array buffer (subseq type 1) value))
    (#\( (buffer-align buffer 8)
     (let ((types (inner-types type)))
       (assert (= (length types) (length value)))
       (loop for member-type in types
             for member in value
             do (put-value buffer member-type member))))
    (#\{ (buffer-align buffer 8)
     (destructuring-bind (key-type value-type) (inner-types type)
       (put-value buffer key-type (car value))
       (put-value buffer value-type (cdr value))))
    (#\v (put-value buffer "g" (variant-signature value))
     (put-value buffer (variant-signature value)
                (variant-value value)))))

(defun marshal-body (signature arguments)
  (let ((buffer (make-buffer))
        (types (split-types signature)))
    (assert (= (length types) (length arguments)))
    (loop for type in types
          for argument in arguments
          do (put-value buffer type argument))
    buffer))

;;; Unmarshalling

(defconstant +max-array-length+ (* 64 1024 1024))

(defconstant +max-message-length+ (* 128 1024 1024))

(defstruct (reader (:constructor make-reader (data little)))
  (data nil :type octets)
  (little t)
  (pos 0 :type fixnum))

(defun reader-align (reader boundary)
  (setf (reader-pos reader)
        (* boundary (ceiling (reader-pos reader) boundary))))

(defun take (reader count)
  "Consume and return COUNT octets."
  (let ((start (reader-pos reader)))
    (when (> (+ start count) (length (reader-data reader)))
      (connection-fail "message is truncated"))
    (setf (reader-pos reader) (+ start count))
    (subseq (reader-data reader) start (+ start count))))

(defun octets-uint (octets little)
  (let ((value 0))
    (if little
        (loop for octet across (reverse octets)
              do (setf value (logior (ash value 8) octet)))
        (loop for octet across octets
              do (setf value (logior (ash value 8) octet))))
    value))

(defun get-uint (reader size)
  (reader-align reader size)
  (octets-uint (take reader size) (reader-little reader)))

(defun get-int (reader size)
  (let ((value (get-uint reader size)))
    (if (logbitp (1- (* 8 size)) value)
        (- value (ash 1 (* 8 size)))
        value)))

(defun get-string (reader length-size)
  (let* ((length (get-uint reader length-size))
         (octets (take reader length)))
    (take reader 1)
    (utf8-to-string octets)))

(defun get-array (reader element-type)
  (let ((length (get-uint reader 4)))
    (when (> length +max-array-length+)
      (connection-fail "array is too long"))
    (reader-align reader (type-alignment element-type))
    (if (string= element-type "y")
        (take reader length)
        (let ((end (+ (reader-pos reader) length)))
          (loop while (< (reader-pos reader) end)
                collect (get-value reader element-type))))))

(defun get-value (reader type)
  "Read one value of the single complete TYPE from READER."
  (ecase (char type 0)
    (#\y (get-uint reader 1))
    (#\b (/= 0 (get-uint reader 4)))
    (#\n (get-int reader 2))
    (#\q (get-uint reader 2))
    (#\i (get-int reader 4))
    (#\u (get-uint reader 4))
    (#\x (get-int reader 8))
    (#\t (get-uint reader 8))
    ((#\s #\o) (get-string reader 4))
    (#\g (get-string reader 1))
    (#\a (get-array reader (subseq type 1)))
    (#\( (reader-align reader 8)
     (loop for member-type in (inner-types type)
           collect (get-value reader member-type)))
    (#\{ (reader-align reader 8)
     (destructuring-bind (key-type value-type) (inner-types type)
       (let* ((key (get-value reader key-type))
              (value (get-value reader value-type)))
         (cons key value))))
    (#\v (let ((signature (get-string reader 1)))
           (make-variant signature (get-value reader signature))))))

;;; Messages

(defconstant +method-call+ 1)
(defconstant +method-return+ 2)
(defconstant +error+ 3)
(defconstant +signal+ 4)

(defstruct message
  type serial path interface member destination error-name
  reply-serial signature body)

(defun encode-message (type serial &key path interface member
                                     destination (signature "")
                                     body)
  (let ((buffer (make-buffer))
        (fields '()))
    (flet ((field (code type value)
             (when value
               (push (list code (make-variant type value)) fields))))
      (field 1 "o" path)
      (field 2 "s" interface)
      (field 3 "s" member)
      (field 6 "s" destination)
      (field 8 "g" (and (plusp (length signature)) signature)))
    (dolist (byte (list (char-code #\l) type 0 1))
      (vector-push-extend byte buffer))
    (put-uint buffer (length body) 4)
    (put-uint buffer serial 4)
    (put-value buffer "a(yv)" (nreverse fields))
    (buffer-align buffer 8)
    (put-octets buffer body)
    (coerce buffer 'octets)))

(defun decode-message (data)
  (let ((little (ecase (aref data 0) (108 t) (66 nil))))
    (let ((reader (make-reader data little))
          (message (make-message)))
      (setf (reader-pos reader) 1)
      (setf (message-type message) (get-uint reader 1))
      (get-uint reader 1)
      (get-uint reader 1)
      (get-uint reader 4)
      (setf (message-serial message) (get-uint reader 4))
      (dolist (field (get-value reader "a(yv)"))
        (let ((value (variant-value (second field))))
          (case (first field)
            (1 (setf (message-path message) value))
            (2 (setf (message-interface message) value))
            (3 (setf (message-member message) value))
            (4 (setf (message-error-name message) value))
            (5 (setf (message-reply-serial message) value))
            (6 (setf (message-destination message) value))
            (8 (setf (message-signature message) value)))))
      (reader-align reader 8)
      (setf (message-body message)
            (loop for type in (split-types
                               (or (message-signature message) ""))
                  collect (get-value reader type)))
      message)))

;;; Connections

(defstruct (connection (:constructor make-connection (socket stream)))
  socket
  stream
  (serial 0)
  (queue '()))

(defun read-exactly (stream count)
  (let* ((data (make-octets count))
         (got (read-sequence data stream)))
    (when (< got count)
      (connection-fail "connection closed by the bus"))
    data))

(defun send-octets (connection octets)
  (write-sequence octets (connection-stream connection))
  (finish-output (connection-stream connection)))

(defun read-message (connection)
  (handler-case
      (let* ((head (read-exactly (connection-stream connection) 16))
             (little (ecase (aref head 0) (108 t) (66 nil)))
             (body-length (octets-uint (subseq head 4 8) little))
             (fields-length (octets-uint (subseq head 12 16) little))
             (total (+ (* 8 (ceiling (+ 16 fields-length) 8))
                       body-length)))
        (when (> total +max-message-length+)
          (connection-fail "message is too long"))
        (let ((data (make-octets total)))
          (replace data head)
          (when (< (read-sequence data (connection-stream connection)
                                  :start 16)
                   total)
            (connection-fail "connection closed by the bus"))
          (decode-message data)))
    (dbus-failure (condition)
      (error condition))
    (error (condition)
      (connection-fail "malformed message (~A)" condition))))

(defun dbus-call (connection destination path interface member
                    &key (signature "") arguments)
  "Call a method and return the list of the reply values."
  (let ((serial (incf (connection-serial connection))))
    (send-octets connection
                 (encode-message +method-call+ serial
                                 :path path :interface interface
                                 :member member
                                 :destination destination
                                 :signature signature
                                 :body (marshal-body signature
                                                     arguments)))
    (loop
      (let ((message (read-message connection)))
        (cond ((and (eql (message-reply-serial message) serial)
                    (= (message-type message) +method-return+))
               (return (message-body message)))
              ((and (eql (message-reply-serial message) serial)
                    (= (message-type message) +error+))
               (error 'dbus-error
                      :name (message-error-name message)
                      :message (first (message-body message))))
              (t (setf (connection-queue connection)
                       (append (connection-queue connection)
                               (list message)))))))))

(defun wait-for-signal (connection path interface member)
  "Block until the signal arrives, return its body values."
  (flet ((matches (message)
           (and (= (message-type message) +signal+)
                (equal (message-path message) path)
                (equal (message-interface message) interface)
                (equal (message-member message) member))))
    (let ((queued (find-if #'matches (connection-queue connection))))
      (if queued
          (progn (setf (connection-queue connection)
                       (remove queued (connection-queue connection)))
                 (message-body queued))
          (loop
            (let ((message (read-message connection)))
              (when (matches message)
                (return (message-body message)))))))))

;;; Opening a connection

(defun unescape-address-value (value)
  (with-output-to-string (out)
    (loop with index = 0
          while (< index (length value))
          do (let ((current (char value index)))
               (if (and (char= current #\%)
                        (<= (+ index 3) (length value)))
                   (progn (write-char
                           (code-char (parse-integer value
                                                     :start (1+ index)
                                                     :end (+ index 3)
                                                     :radix 16))
                           out)
                          (incf index 3))
                   (progn (write-char current out)
                          (incf index)))))))

(defun parse-address-entry (entry)
  "Return the transport and an alist of the parameters."
  (let* ((colon (position #\: entry))
         (parameters
           (when colon
             (loop for pair in (split-string (subseq entry (1+ colon))
                                             #\,)
                   for equals = (position #\= pair)
                   when equals
                     collect (cons (subseq pair 0 equals)
                                   (unescape-address-value
                                    (subseq pair (1+ equals))))))))
    (values (and colon (subseq entry 0 colon)) parameters)))

(defun session-bus-socket-paths ()
  "Return the candidate socket paths of the session bus."
  (let ((paths '())
        (address (getenv "DBUS_SESSION_BUS_ADDRESS"))
        (runtime-dir (getenv "XDG_RUNTIME_DIR")))
    (when address
      (dolist (entry (split-string address #\;))
        (multiple-value-bind (transport parameters)
            (parse-address-entry entry)
          (let ((path (cdr (assoc "path" parameters
                                  :test #'string=))))
            (when (and (equal transport "unix") path)
              (push path paths))))))
    (when runtime-dir
      (push (format nil "~A/bus" runtime-dir) paths))
    (push (format nil "/run/user/~D/bus" (sb-unix:unix-getuid))
          paths)
    (remove-duplicates (nreverse paths) :test #'string=
                                        :from-end t)))

(defun open-socket (path)
  (let ((socket (make-instance 'sb-bsd-sockets:local-socket
                               :type :stream)))
    (handler-case
        (progn (sb-bsd-sockets:socket-connect socket path)
               socket)
      (error (condition)
        (ignore-errors (sb-bsd-sockets:socket-close socket))
        (connection-fail "cannot connect to ~A: ~A" path condition)))))

(defun ascii-octets (string)
  (map 'octets #'char-code string))

(defun hex-encode (string)
  (format nil "~(~{~2,'0X~}~)" (map 'list #'char-code string)))

(defun read-auth-line (stream)
  (with-output-to-string (out)
    (loop for byte = (read-byte stream nil nil)
          do (cond ((null byte)
                    (connection-fail "connection closed in handshake"))
                   ((= byte 10) (return))
                   ((/= byte 13) (write-char (code-char byte) out))))))

(defun authenticate (stream)
  (let ((uid (format nil "~D" (sb-unix:unix-getuid))))
    (write-sequence (ascii-octets
                     (format nil "~CAUTH EXTERNAL ~A~C~C"
                             (code-char 0) (hex-encode uid)
                             #\Return #\Newline))
                    stream)
    (finish-output stream)
    (let ((reply (read-auth-line stream)))
      (unless (and (>= (length reply) 2) (string= "OK" reply
                                                  :end2 2))
        (connection-fail "authentication refused: ~A" reply)))
    (write-sequence (ascii-octets
                     (format nil "BEGIN~C~C" #\Return #\Newline))
                    stream)
    (finish-output stream)))

(defun connect-session-bus ()
  "Connect and authenticate to the session bus."
  (let ((paths (session-bus-socket-paths))
        (failure nil))
    (dolist (path paths (error failure))
      (handler-case
          (let ((socket (open-socket path))
                (done nil))
            (unwind-protect
                 (let* ((stream (sb-bsd-sockets:socket-make-stream
                                 socket :input t :output t
                                        :element-type
                                        '(unsigned-byte 8)
                                        :buffering :full))
                        (connection (make-connection socket stream)))
                   (authenticate stream)
                   (dbus-call connection "org.freedesktop.DBus"
                                "/org/freedesktop/DBus"
                                "org.freedesktop.DBus" "Hello")
                   (setf done t)
                   (return connection))
              (unless done
                (ignore-errors
                 (sb-bsd-sockets:socket-close socket)))))
        (dbus-failure (condition)
          (setf failure condition))))))

(defun disconnect (connection)
  "Close CONNECTION."
  (ignore-errors
   (sb-bsd-sockets:socket-close (connection-socket connection)))
  nil)

(defmacro with-session-bus ((variable) &body body)
  "Run BODY with VARIABLE bound to a session bus connection."
  `(let ((,variable (connect-session-bus)))
     (unwind-protect (progn ,@body)
       (disconnect ,variable))))

(defun bus-name-available-p (connection name &key activatable)
  "True if NAME is owned, or ACTIVATABLE and startable on demand."
  (flet ((bus-call (member signature arguments)
           (first (dbus-call connection "org.freedesktop.DBus"
                             "/org/freedesktop/DBus"
                             "org.freedesktop.DBus" member
                             :signature signature
                             :arguments arguments))))
    (or (bus-call "NameHasOwner" "s" (list name))
        (and activatable
             (member name (bus-call "ListActivatableNames" "" '())
                     :test #'string=)
             t))))
