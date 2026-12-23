(ns blake3.core-test
  "The vendored BLAKE3 primitive must match the published reference vectors,
  and hashing a file must equal hashing the same bytes in memory."
  (:require [clojure.test :refer [deftest is]]
            [clojure.java.io :as io]
            [blake3.core :as blake3])
  (:import [java.util Arrays]))

(defn- hex [^bytes bs]
  (apply str (map #(format "%02x" (bit-and % 0xff)) bs)))

;; Official BLAKE3-team test vectors (input byte i = i mod 251), taken from
;; https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
;; (unkeyed `hash`, first 32 bytes / 64 hex chars of the XOF). Boundary
;; lengths around the 64-byte block and 1024-byte chunk sizes are included
;; deliberately, since that is where off-by-one/tree-balancing bugs hide.
(def ^:private official-test-vectors
  [[0 "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"]
   [1 "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"]
   [63 "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"]
   [64 "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"]
   [65 "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"]
   [1023 "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"]
   [1024 "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"]
   [1025 "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"]
   [2048 "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"]
   [2049 "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"]
   [3072 "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"]
   [3073 "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"]
   [4096 "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"]
   [4097 "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"]
   [5120 "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833"]
   [6144 "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205"]
   [7168 "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a"]
   [8192 "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"]
   [16384 "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"]
   [31744 "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47"]
   [102400 "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"]])

(deftest matches-official-blake3-test-vectors
  (doseq [[len expected] official-test-vectors]
    (let [input (byte-array (map #(unchecked-byte (mod % 251)) (range len)))]
      (is (= expected (hex (blake3/hash-bytes input)))
          (str len " bytes")))))

;; BLAKE3-256 reference known-answer values.
(deftest matches-reference-vectors
  (is (= "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
         (hex (blake3/hash-bytes (byte-array 0))))
      "empty input")
  (is (= "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
         (hex (blake3/hash-bytes (.getBytes "abc" "UTF-8"))))
      "\"abc\"")
  (is (= 32 (alength (blake3/hash-bytes (.getBytes "anything" "UTF-8"))))
      "BLAKE3-256 output width"))

(deftest hash-file-equals-hash-bytes
  (let [f (java.io.File/createTempFile "blake3" ".bin")
        payload (byte-array (map unchecked-byte (range 0 256)))]
    (try
      (with-open [o (io/output-stream f)] (.write o payload))
      (is (Arrays/equals ^bytes (blake3/hash-bytes payload)
                         ^bytes (blake3/hash-file f)))
      (finally (.delete f)))))

(deftest hash-stream-equals-hash-bytes-across-buffer-boundaries
  ;; Cross several multiples of stream-buffer-bytes plus a ragged tail so the
  ;; final short `.update` chunk is exercised.
  (doseq [n [0 1 1024 blake3/stream-buffer-bytes
             (inc blake3/stream-buffer-bytes)
             (+ (* 3 blake3/stream-buffer-bytes) 7)]]
    (let [payload (byte-array (map #(unchecked-byte (mod % 251)) (range n)))]
      (is (Arrays/equals ^bytes (blake3/hash-bytes payload)
                         ^bytes (blake3/hash-stream (java.io.ByteArrayInputStream. payload)))
          (str n " bytes")))))

(deftest hash-copy!-tees-bytes-and-digest
  (let [payload (byte-array (map #(unchecked-byte (mod % 251))
                                 (range (+ (* 2 blake3/stream-buffer-bytes) 13))))
        sink (java.io.ByteArrayOutputStream.)
        digest (blake3/hash-copy! (java.io.ByteArrayInputStream. payload) sink)]
    (is (Arrays/equals ^bytes payload (.toByteArray sink)) "every byte reached the sink")
    (is (Arrays/equals ^bytes (blake3/hash-bytes payload) ^bytes digest)
        "the returned digest is of exactly those bytes")))
