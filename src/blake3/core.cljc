(ns blake3.core
  "Pure-Clojure BLAKE3-256 (unkeyed hash, default 32-byte output only):
  chunking (1024-byte chunks of 64-byte blocks), the 7-round compression
  function, and a balanced-binary-tree merge of chunk chaining values via a
  CV stack. Mirrors
  https://github.com/BLAKE3-team/BLAKE3/blob/master/reference_impl/reference_impl.py.

  Deliberately dependency-free: only `clojure.core` plus host interop also
  available under Babashka (`java.io`, `java.util.Arrays`, `System`). No
  namespace from the owning repository or any library is required, which is
  why this file now lives as a standalone library (`blake3.core`).

  Markedly slower than a native or Java backing for large inputs;
  correctness, not throughput, is the goal here. The streaming entry points
  still read in bounded `stream-buffer-bytes` chunks rather than slurping
  their input, so memory stays bounded regardless of input size."
  (:import [java.io File InputStream OutputStream FileInputStream]
           [java.util Arrays]))

(def ^:const digest-bytes
  "BLAKE3-256 output length in bytes — the only width this implementation emits."
  32)

(def ^:const stream-buffer-bytes
  "Read-chunk size for the streaming digest helpers. Bounds the working set
  for content of any size: `hash-stream` / `hash-copy!` never hold more than
  this many bytes of the object in memory regardless of how large it is."
  65536)

;; -------------------------------------------------------------------
;; BLAKE3 core (unkeyed hash, default 32-byte output only).

(def ^:const ^:private CHUNK-START 1)
(def ^:const ^:private CHUNK-END 2)
(def ^:const ^:private PARENT 4)
(def ^:const ^:private ROOT 8)

(def ^:private ^:const MASK 0xFFFFFFFF)

(def ^:private IV (long-array [0x6A09E667 0xBB67AE85 0x3C6EF372 0xA54FF53A
                              0x510E527F 0x9B05688C 0x1F83D9AB 0x5BE0CD19]))

;; Message word permutation applied to derive each round's schedule from the
;; previous round's, starting from round 1 (round 0 uses [0..15]
;; unpermuted).
(def ^:private MSG-PERMUTATION [2 6 3 10 7 0 4 13 1 11 12 5 9 14 15 8])

(defmacro ^:private rotr32
  "Rotate-right a 32-bit value (held in a long) by `n` bits."
  [x n]
  `(bit-and (bit-or (unsigned-bit-shift-right ~x ~n)
                    (bit-shift-left ~x (- 32 ~n)))
            MASK))

(defn- g!
  "One BLAKE3 G mixing step, mutating `^longs state` in place at indices
  a b c d using message words mx, my (both longs, 32-bit values)."
  [^longs state a b c d mx my]
  (aset state a (bit-and (+ (aget state a) (aget state b) mx) MASK))
  (aset state d (rotr32 (bit-xor (aget state d) (aget state a)) 16))
  (aset state c (bit-and (+ (aget state c) (aget state d)) MASK))
  (aset state b (rotr32 (bit-xor (aget state b) (aget state c)) 12))
  (aset state a (bit-and (+ (aget state a) (aget state b) my) MASK))
  (aset state d (rotr32 (bit-xor (aget state d) (aget state a)) 8))
  (aset state c (bit-and (+ (aget state c) (aget state d)) MASK))
  (aset state b (rotr32 (bit-xor (aget state b) (aget state c)) 7))
  nil)

(defn- round!
  "One BLAKE3 round: columns then diagonals, using `^longs m` in the
  current (already permuted, for rounds after the first) order."
  [^longs state ^longs m]
  (g! state 0 4 8 12 (aget m 0) (aget m 1))
  (g! state 1 5 9 13 (aget m 2) (aget m 3))
  (g! state 2 6 10 14 (aget m 4) (aget m 5))
  (g! state 3 7 11 15 (aget m 6) (aget m 7))
  (g! state 0 5 10 15 (aget m 8) (aget m 9))
  (g! state 1 6 11 12 (aget m 10) (aget m 11))
  (g! state 2 7 8 13 (aget m 12) (aget m 13))
  (g! state 3 4 9 14 (aget m 14) (aget m 15))
  nil)

(defn- permute!
  "Apply MSG-PERMUTATION to `^longs m` in place, using `^longs scratch`
  as scratch space to avoid allocation."
  [^longs m ^longs scratch]
  (dotimes [i 16]
    (aset scratch i (aget m (nth MSG-PERMUTATION i))))
  (System/arraycopy scratch 0 m 0 16)
  nil)

(defn- words->bytes-le
  "Read up to 64 bytes from `^bytes block` starting at `off` with length
  `len` (< 64 means zero-padded) into 16 32-bit little-endian words,
  returned as a fresh `^longs` array."
  ^longs [^bytes block ^long off ^long len]
  (let [m (long-array 16)]
    (dotimes [i 16]
      (let [base (+ off (* i 4))
            rem (- len (* i 4))
            b0 (if (pos? rem) (bit-and (long (aget block (+ base 0))) 0xff) 0)
            b1 (if (> rem 1) (bit-and (long (aget block (+ base 1))) 0xff) 0)
            b2 (if (> rem 2) (bit-and (long (aget block (+ base 2))) 0xff) 0)
            b3 (if (> rem 3) (bit-and (long (aget block (+ base 3))) 0xff) 0)]
        (aset m i (bit-or (if (pos? rem) b0 0)
                           (if (> rem 1) (bit-shift-left b1 8) 0)
                           (if (> rem 2) (bit-shift-left b2 16) 0)
                           (if (> rem 3) (bit-shift-left b3 24) 0)))))
    m))

(defn- compress
  "The BLAKE3 compression function. `cv` is the 8-word chaining value
  (^longs), `block-words` the 16 32-bit message words (^longs),
  `counter` the chunk counter (long), `block-len` the actual byte
  length of the block (long), `flags` the flags word (long). Returns
  the full 16-word output (^longs) — words 0-7 are the new chaining
  value / 32-byte hash for non-root and root callers alike; words 8-15
  are only needed for XOF output beyond 32 bytes, which no caller here
  uses."
  ^longs [^longs cv ^longs block-words counter block-len flags]
  (let [state (long-array 16)
        scratch (long-array 16)
        m (long-array 16)
        counter (long counter)]
    (dotimes [i 8] (aset state i (aget cv i)))
    (dotimes [i 4] (aset state (+ 8 i) (aget ^longs IV i)))
    (aset state 12 (bit-and counter MASK))
    (aset state 13 (bit-and (unsigned-bit-shift-right counter 32) MASK))
    (aset state 14 (long block-len))
    (aset state 15 (long flags))
    (System/arraycopy block-words 0 m 0 16)
    (dotimes [round 7]
      (when (pos? round) (permute! m scratch))
      (round! state m))
    (let [out (long-array 16)]
      (dotimes [i 8]
        (aset out i (bit-xor (aget state i) (aget state (+ i 8))))
        (aset out (+ i 8) (bit-xor (aget state (+ i 8)) (aget cv i))))
      out)))

(defn- first-8
  "First 8 words of a compress output as a fresh ^longs array — the
  chaining value / 32-byte hash."
  ^longs [^longs out16]
  (Arrays/copyOf out16 8))

(defn- hash-one-chunk
  "Compress the bytes `[off, off+len)` of `^bytes buf` as one BLAKE3
  chunk with chunk counter `counter`. `root?` sets the ROOT flag on the
  chunk's final (only, if root) block, for the single-chunk-input
  case. Returns the chunk's 8-word chaining value (^longs), or — when
  root? — the 32-byte root hash's first 8 words."
  ^longs [^bytes buf off len counter root?]
  (let [off (long off)
        len (long len)
        n-blocks (max 1 (long (Math/ceil (/ (double len) 64.0))))
        cv (long-array 8)]
    (dotimes [i 8] (aset cv i (aget ^longs IV i)))
    (loop [cv cv, b 0]
      (if (= b n-blocks)
        cv
        (let [b-off (+ off (* b 64))
              remaining (- len (* b 64))
              b-len (max 0 (min 64 remaining))
              first? (zero? b)
              last? (= b (dec n-blocks))
              flags (bit-or (if first? CHUNK-START 0)
                             (if last? CHUNK-END 0)
                             (if (and last? root?) ROOT 0))
              block-words (words->bytes-le buf b-off b-len)
              out (compress cv block-words counter b-len flags)]
          (recur (first-8 out) (inc b)))))))

(defn- parent-cv
  "Combine two 8-word chaining values into their parent's chaining
  value. `root?` sets the ROOT flag on this merge (only true for the
  very last merge that produces the whole tree's root)."
  ^longs [^longs left ^longs right ^Boolean root?]
  (let [block-words (long-array 16)]
    (dotimes [i 8]
      (aset block-words i (aget left i))
      (aset block-words (+ i 8) (aget right i)))
    (first-8 (compress IV block-words 0 64 (bit-or PARENT (if root? ROOT 0))))))

;; A balanced-binary-tree CV-merge stack, plain functions over an
;; atom'd vector rather than a protocol/reify — this sidesteps a
;; Clojure compiler quirk where a protocol method touched by
;; primitive-long call sites elsewhere in this file forces implementers
;; onto a primitive `IFn` interface (`IFn$OOLLO` and friends) that a
;; `reify` here would not otherwise implement. Plain functions have no
;; such arity specialization.
;;
;; Implements BLAKE3's chunk-to-root merge: after each new chunk CV is
;; pushed, merge with the top of the stack once for each trailing zero
;; bit of the completed chunk count, mirroring the reference
;; implementation's `Hasher::add_chunk_chaining_value`.

(defn- new-cv-stack
  []
  (atom []))

(defn- push-chunk!
  [stack cv chunks-so-far]
  (swap! stack conj cv)
  ;; Merge while the number of completed chunks is divisible by an
  ;; increasing power of two (a running popcount-style balance).
  (loop [total (long chunks-so-far)]
    (when (and (> (count @stack) 1) (even? total))
      (let [s @stack
            right (peek s)
            left (peek (pop s))
            merged (parent-cv left right false)]
        (reset! stack (conj (pop (pop s)) merged))
        (recur (quot total 2))))))

(defn- push-final-chunk!
  "Append the LAST chunk's CV onto the stack without `push-chunk!`'s
  eager balancing merges. The final tree merge must always happen
  inside `finish` (so it — and only it — carries ROOT); if the total
  chunk count happens to be an exact power of two, `push-chunk!`'s
  eager merges would otherwise collapse the stack to one entry
  under a plain PARENT flag before `finish` ever runs, silently
  dropping ROOT from the actual root node. Keeping the last chunk out
  of that eager balancing and always doing the final fold in `finish`
  avoids that."
  [stack cv]
  (swap! stack conj cv))

(defn- finish
  [stack]
  ;; Merge all remaining stack entries right-to-left, ROOT on the very
  ;; last merge (or return the lone entry as-is if only one).
  (loop [s @stack]
    (cond
      (= (count s) 1) (peek s)
      (= (count s) 2) (parent-cv (peek (pop s)) (peek s) true)
      :else
      (let [right (peek s)
            left (peek (pop s))
            merged (parent-cv left right false)]
        (recur (conj (pop (pop s)) merged))))))

(defn- longs8->bytes32
  ^bytes [^longs w]
  (let [out (byte-array 32)]
    (dotimes [i 8]
      (let [v (aget w i)]
        (aset out (+ (* i 4) 0) (unchecked-byte v))
        (aset out (+ (* i 4) 1) (unchecked-byte (bit-shift-right v 8)))
        (aset out (+ (* i 4) 2) (unchecked-byte (bit-shift-right v 16)))
        (aset out (+ (* i 4) 3) (unchecked-byte (bit-shift-right v 24)))))
    out))

(defn- hash-byte-array
  "Full BLAKE3-256 digest of `^bytes data` (or `nil`, treated as
  empty)."
  ^bytes [^bytes data]
  (let [len (long (if data (alength data) 0))]
    (if (<= len 1024)
      ;; Single chunk: its own (possibly multi-block) compression is
      ;; the root directly — no tree merge needed at all.
      (longs8->bytes32 (hash-one-chunk (or data (byte-array 0)) 0 len 0 true))
      (let [stack (new-cv-stack)
            n-chunks (long (Math/ceil (/ (double len) 1024.0)))]
        (dotimes [i n-chunks]
          (let [c-off (* i 1024)
                c-len (min 1024 (- len c-off))
                cv (hash-one-chunk data c-off c-len i false)
                last? (= i (dec n-chunks))]
            (if last?
              (push-final-chunk! stack cv)
              (push-chunk! stack cv (inc i)))))
        (longs8->bytes32 (finish stack))))))

;; -------------------------------------------------------------------
;; Streaming incremental hasher: feeds data through the same
;; chunk/tree logic above but accepts input piecemeal (bounded-memory
;; reads), buffering only up to one 1024-byte chunk plus the O(log n)
;; CV stack at a time.

;; A streaming BLAKE3 hasher, represented as a plain map of atoms plus
;; ordinary functions (`hasher-update!` / `hasher-digest!`) rather than
;; a protocol/reify — see the CV-stack comment above for why: a
;; `defprotocol` method hinted with ^long params here forces any
;; `reify` implementer onto a primitive `IFn` interface, and plain
;; functions avoid that entirely. Bounded to one 1024-byte chunk buffer
;; plus the O(log n) CV stack, regardless of total input length.
;; `hasher-update!` may be called any number of times with arbitrarily
;; sized slices; `hasher-digest!` finalizes and returns the 32-byte
;; hash.

(defn- new-incremental-hasher
  []
  {:stack (new-cv-stack)
   :chunk-buf (byte-array 1024)
   :chunk-fill (atom 0)
   :chunk-count (atom 0)})

(defn- hasher-update!
  [hasher ^bytes buf off len]
  (let [{:keys [stack ^bytes chunk-buf chunk-fill chunk-count]} hasher
        flush-full-chunk!
        ;; Called only once we know another chunk follows this one, so
        ;; the buffered chunk is definitely not the root.
        (fn []
          (let [cv (hash-one-chunk chunk-buf 0 @chunk-fill @chunk-count false)]
            (swap! chunk-count inc)
            (push-chunk! stack cv @chunk-count))
          (reset! chunk-fill 0))]
    (loop [o (long off), remaining (long len)]
      (when (pos? remaining)
        (let [space (- 1024 @chunk-fill)
              take-n (min space remaining)]
          (when (pos? take-n)
            (System/arraycopy buf o chunk-buf @chunk-fill take-n)
            (swap! chunk-fill + take-n))
          (if (and (= @chunk-fill 1024) (> remaining take-n))
            ;; Chunk buffer full and more data still coming: this
            ;; chunk is not the last, flush it into the tree.
            (do (flush-full-chunk!)
                (recur (long (+ o take-n)) (long (- remaining take-n))))
            (recur (long (+ o take-n)) (long (- remaining take-n)))))))))

(defn- hasher-digest!
  ^bytes [hasher]
  (let [{:keys [stack ^bytes chunk-buf chunk-fill chunk-count]} hasher]
    (if (zero? @chunk-count)
      ;; Nothing ever flushed: the whole input (0..1024 bytes) is a
      ;; single chunk, and its own compression is the root.
      (longs8->bytes32 (hash-one-chunk chunk-buf 0 @chunk-fill 0 true))
      (do
        ;; The final chunk (possibly empty only when total length is
        ;; an exact multiple of 1024) is the tree's last leaf, never
        ;; root-flagged here — the last tree merge in `finish` carries
        ;; ROOT instead.
        (let [cv (hash-one-chunk chunk-buf 0 @chunk-fill @chunk-count false)]
          (push-final-chunk! stack cv))
        (longs8->bytes32 (finish stack))))))

;; -------------------------------------------------------------------
;; Public seam.

(defn hash-bytes
  "The 32-byte BLAKE3-256 digest of `data`."
  ^bytes [^bytes data]
  (hash-byte-array data))

(defn hash-copy!
  "Copy every byte from `in` to `out` in `stream-buffer-bytes` chunks
  and return the 32-byte BLAKE3-256 digest of the bytes copied — a tee
  that hashes and spools in one bounded-memory pass. Closes neither
  stream; the caller owns both lifecycles."
  ^bytes [^InputStream in ^OutputStream out]
  (let [h (new-incremental-hasher)
        buf (byte-array stream-buffer-bytes)]
    (loop []
      (let [n (.read in buf)]
        (when (pos? n)
          (.write out buf 0 n)
          (hasher-update! h buf 0 n)
          (recur))))
    (hasher-digest! h)))

(defn hash-stream
  "The 32-byte BLAKE3-256 digest of every byte read from `in`,
  consumed in `stream-buffer-bytes` chunks — never slurped whole. Does
  not close `in`."
  ^bytes [^InputStream in]
  (hash-copy! in (OutputStream/nullOutputStream)))

(defn hash-file
  "The 32-byte BLAKE3-256 digest of the contents of `file`, read in
  bounded chunks rather than slurped into memory."
  ^bytes [^File file]
  (with-open [in (FileInputStream. file)]
    (hash-stream in)))
