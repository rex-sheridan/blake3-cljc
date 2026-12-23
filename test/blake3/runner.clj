(ns blake3.runner
  (:require [clojure.test :as t]
            [blake3.core-test]))
(defn -main [& _]
  (let [{:keys [fail error]} (t/run-tests 'blake3.core-test)]
    (System/exit (if (zero? (+ fail error)) 0 1))))
