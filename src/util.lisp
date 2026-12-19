;;;; util.lisp -- UTF-8 and UTF-16 codecs, string helpers

(in-package #:cl-keyring.util)

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(define-condition encoding-error (error)
  ((reason :initarg :reason :reader encoding-error-reason))
  (:report (lambda (condition stream)
             (format stream "Invalid text encoding: ~A"
                     (encoding-error-reason condition)))))

(defun make-octets (length)
  "Return a zeroed octet vector of LENGTH."
  (make-array length :element-type '(unsigned-byte 8)
                     :initial-element 0))

(defun bad-encoding (reason)
  (error 'encoding-error :reason reason))

(defun new-output (size)
  (make-array size :element-type '(unsigned-byte 8)
                   :adjustable t :fill-pointer 0))

(defun new-text (size)
  (make-array size :element-type 'character
                   :adjustable t :fill-pointer 0))

(defun surrogate-p (code)
  (<= #xD800 code #xDFFF))

;;; UTF-8

(defun string-to-utf8 (string)
  "Encode STRING as UTF-8 octets."
  (let ((out (new-output (length string))))
    (flet ((emit (byte) (vector-push-extend byte out)))
      (loop for char across string
            for code = (char-code char)
            do (cond ((surrogate-p code)
                      (bad-encoding "surrogate in string"))
                     ((< code #x80)
                      (emit code))
                     ((< code #x800)
                      (emit (logior #xC0 (ash code -6)))
                      (emit (logior #x80 (logand code #x3F))))
                     ((< code #x10000)
                      (emit (logior #xE0 (ash code -12)))
                      (emit (logior #x80 (logand (ash code -6) #x3F)))
                      (emit (logior #x80 (logand code #x3F))))
                     (t
                      (emit (logior #xF0 (ash code -18)))
                      (emit (logior #x80 (logand (ash code -12) #x3F)))
                      (emit (logior #x80 (logand (ash code -6) #x3F)))
                      (emit (logior #x80 (logand code #x3F)))))))
    (coerce out 'octets)))

(defun utf8-sequence-length (lead)
  (cond ((< lead #x80) 1)
        ((<= #xC2 lead #xDF) 2)
        ((<= #xE0 lead #xEF) 3)
        ((<= #xF0 lead #xF4) 4)
        (t (bad-encoding "invalid UTF-8 lead byte"))))

(defun utf8-decode-at (octets index end)
  "Return the code point at INDEX and its encoded length."
  (let* ((lead (aref octets index))
         (length (utf8-sequence-length lead))
         (code (case length
                 (1 lead)
                 (2 (logand lead #x1F))
                 (3 (logand lead #x0F))
                 (t (logand lead #x07)))))
    (when (> (+ index length) end)
      (bad-encoding "truncated UTF-8 sequence"))
    (loop for k from 1 below length
          for byte = (aref octets (+ index k))
          do (unless (= (logand byte #xC0) #x80)
               (bad-encoding "invalid UTF-8 continuation byte"))
             (setf code (logior (ash code 6) (logand byte #x3F))))
    (when (or (< code (svref #(0 0 #x80 #x800 #x10000) length))
              (surrogate-p code)
              (> code #x10FFFF))
      (bad-encoding "invalid UTF-8 code point"))
    (values code length)))

(defun utf8-to-string (octets &key (start 0) (end (length octets)))
  "Decode UTF-8 OCTETS into a string."
  (let ((out (new-text (- end start)))
        (index start))
    (loop while (< index end)
          do (multiple-value-bind (code length)
                 (utf8-decode-at octets index end)
               (vector-push-extend (code-char code) out)
               (incf index length)))
    (coerce out 'simple-string)))

;;; UTF-16, little endian

(defun string-to-utf16le (string)
  "Encode STRING as UTF-16LE octets, without a BOM."
  (let ((out (new-output (* 2 (length string)))))
    (flet ((emit-unit (unit)
             (vector-push-extend (ldb (byte 8 0) unit) out)
             (vector-push-extend (ldb (byte 8 8) unit) out)))
      (loop for char across string
            for code = (char-code char)
            do (cond ((surrogate-p code)
                      (bad-encoding "surrogate in string"))
                     ((< code #x10000)
                      (emit-unit code))
                     (t
                      (let ((offset (- code #x10000)))
                        (emit-unit (+ #xD800 (ash offset -10)))
                        (emit-unit (+ #xDC00
                                      (logand offset #x3FF))))))))
    (coerce out 'octets)))

(defun utf16le-to-string (octets &key (start 0)
                                   (end (length octets)))
  "Decode UTF-16LE OCTETS into a string."
  (when (oddp (- end start))
    (bad-encoding "odd length for UTF-16"))
  (let ((out (new-text (floor (- end start) 2)))
        (index start))
    (flet ((next-unit ()
             (prog1 (logior (aref octets index)
                            (ash (aref octets (1+ index)) 8))
               (incf index 2))))
      (loop while (< index end)
            do (let ((unit (next-unit)))
                 (cond ((<= #xD800 unit #xDBFF)
                        (when (>= index end)
                          (bad-encoding "truncated surrogate pair"))
                        (let ((low (next-unit)))
                          (unless (<= #xDC00 low #xDFFF)
                            (bad-encoding "invalid low surrogate"))
                          (vector-push-extend
                           (code-char (+ #x10000
                                         (ash (- unit #xD800) 10)
                                         (- low #xDC00)))
                           out)))
                       ((<= #xDC00 unit #xDFFF)
                        (bad-encoding "unpaired low surrogate"))
                       (t (vector-push-extend (code-char unit)
                                              out))))))
    (coerce out 'simple-string)))

;;; Strings and environment

(defun split-string (string separator)
  "Split STRING at each SEPARATOR character."
  (loop with start = 0
        for position = (position separator string :start start)
        collect (subseq string start position)
        while position
        do (setf start (1+ position))))

(defun getenv (name)
  "Return the environment variable NAME, or NIL when empty."
  (let ((value (uiop:getenv name)))
    (and value (plusp (length value)) value)))
