;;;; prime_tabhash.lisp -- Common Lisp (SBCL)
;;;;
;;;; Usage:
;;;;   sbcl --script prime_tabhash.lisp
;;;;   sbcl --script prime_tabhash.lisp M136279841.txt result.txt
;;;;   sbcl --script prime_tabhash.lisp --self-test
;;;;
;;;; With no arguments, load the record prime from M136279841.txt.
;;;; If absent, download and extract the official GIMPS decimal digits
;;;; using curl and unzip (both must be installed).
;;;; A custom input file must contain only decimal digits and whitespace.
;;;;
;;;; tabhash removes adjacent, non-overlapping occurrences of "99".
;;;; The output is a digit string, not necessarily a prime number.

(defconstant +mersenne-exponent+ 136279841)
(defconstant +record-digit-count+ 41024320)

(defparameter *prime-file* "M136279841.txt")
(defparameter *prime-url*
  "https://www.mersenne.org/primes/digits/M136279841.zip")
(defparameter *output-file* "deleted_reversed_prime_reversed.txt")

(defun run-command (program arguments &key (output *standard-output*))
  "Run an external program and signal an error if it fails."
  (let ((process
          (sb-ext:run-program program arguments
                              :search t :wait t
                              :output output :error *error-output*)))
    (unless (eql (sb-ext:process-exit-code process) 0)
      (error "Command failed: ~a (exit status ~a)"
             program (sb-ext:process-exit-code process)))))

(defun download-largest-prime (&optional (path *prime-file*))
  "Download the official GIMPS digit file and extract it to PATH."
  (let ((archive (concatenate 'string path ".zip"))
        (temporary (concatenate 'string path ".part")))
    (format t "Downloading M~d from GIMPS...~%" +mersenne-exponent+)
    (run-command "curl" (list "-fL" "--retry" "3" "-o" archive *prime-url*))
    (unwind-protect
        (progn
          (with-open-file (out temporary :direction :output
                               :if-exists :supersede
                               :element-type 'base-char
                               :external-format :ascii)
            (run-command "unzip" (list "-p" archive) :output out))
          (rename-file temporary path))
      (when (probe-file temporary) (delete-file temporary)))
    (delete-file archive)
    path))

(defun load-prime (path &key expected-length)
  "Load plain decimal digits from PATH, ignoring ASCII whitespace."
  (with-open-file (in path :direction :input :external-format :ascii)
    (let ((digits (make-array (file-length in)
                              :element-type 'base-char :fill-pointer 0))
          (buffer (make-string 65536 :element-type 'base-char)))
      (loop for count = (read-sequence buffer in)
            while (plusp count)
            do (loop for i below count
                     for ch = (char buffer i)
                     do (cond
                          ((digit-char-p ch 10)
                           (vector-push ch digits))
                          ((member ch '(#\Space #\Tab #\Newline
                                        #\Return #\Page)) nil)
                          (t (error "Unexpected character in ~a: ~s" path ch)))))
      (when (zerop (length digits))
        (error "Input contains no digits: ~a" path))
      (when (and expected-length (/= (length digits) expected-length))
        (error "Expected ~:d digits; loaded ~:d."
               expected-length (length digits)))
      digits)))

(defun tabhash (digits)
  "Repeatedly discover and remove adjacent 99 pairs in DIGITS.

Return two values: the surviving digit string and number of pairs removed.
A string-backed stack performs the repeated deletion in O(n) time.
The input is not modified."
  (let ((remaining (make-array (length digits)
                                :element-type 'base-char
                                :fill-pointer 0))
        (pairs 0))
    (loop for ch across digits
          do (if (and (char= ch #\9)
                      (plusp (length remaining))
                      (char= #\9 (char remaining (1- (length remaining)))))
                 (progn
                   ;; Together the previous 9 and this 9 form a pair.
                   (vector-pop remaining)
                   (incf pairs))
                 (vector-push ch remaining)))
    (values remaining pairs)))

(defun process-prime (prime)
  "Reverse PRIME, delete 99 pairs with tabhash, then reverse the result.

Return the final digit string and the number of pairs removed."
  (let ((reversed-prime (reverse prime)))
    (multiple-value-bind (deleted-reversed-prime pair-count)
        (tabhash reversed-prime)
      (values (nreverse deleted-reversed-prime) pair-count))))

(defun save-result (digits path)
  "Write the resulting digits exactly, without a trailing newline."
  (with-open-file (out path :direction :output
                       :if-exists :supersede :if-does-not-exist :create
                       :external-format :ascii)
    (write-sequence digits out)))

(defun self-test ()
  "Check non-overlapping repeated deletion and reversal."
  (dolist (example '(("12345" "12345" 0)
                     ("99" "" 1)
                     ("999" "9" 1)
                     ("9999" "" 2)
                     ("19929993" "1293" 2)
                     ("990099" "00" 2)
                     ("12399994599" "12345" 3)))
    (destructuring-bind (input expected expected-pairs) example
      (multiple-value-bind (result pairs) (process-prime input)
        (assert (string= result expected))
        (assert (= pairs expected-pairs))
        (assert (= (length input) (+ (length result) (* 2 pairs))))
        (assert (not (search "99" result))))))
  (format t "All self-tests passed.~%"))

(defun main (&optional (arguments (cdr sb-ext:*posix-argv*)))
  (cond
    ((equal arguments '("--self-test")) (self-test))
    ((> (length arguments) 2)
     (error "Usage: sbcl --script prime_tabhash.lisp [input.txt [output.txt]]"))
    (t
     (let* ((input-path (or (first arguments) *prime-file*))
            (output-path (or (second arguments) *output-file*))
            (record-mode (null arguments)))
       (when (and record-mode (not (probe-file input-path)))
         (download-largest-prime input-path))
       (format t "Loading decimal digits from ~a...~%" input-path)
       (let ((prime (load-prime input-path
                                :expected-length (when record-mode
                                                   +record-digit-count+))))
         (format t "Original digits: ~:d~%" (length prime))
         (multiple-value-bind (result pairs) (process-prime prime)
           (assert (= (length prime) (+ (length result) (* 2 pairs))))
           (save-result result output-path)
           (format t "99 pairs removed: ~:d~%Digits deleted: ~:d~%~
                      Remaining digits: ~:d~%Saved to: ~a~%"
                   pairs (* 2 pairs) (length result) output-path)))))))

(main)
