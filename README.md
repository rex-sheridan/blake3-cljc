# blake3 — pure-Clojure BLAKE3-256

Zero-dependency, portable (`.cljc`) BLAKE3-256 (unkeyed hash, default
32-byte output only). Mirrors the reference implementation at
<https://github.com/BLAKE3-team/BLAKE3/blob/master/reference_impl/reference_impl.py>.

## Depend on it

Zero dependencies. Depend on this repository by pinned git SHA (the
owner's chosen publishing path — no Clojars artifact), for example:

```clojure
;; deps.edn (and bb.edn the same way)
io.github.rex-sheridan/blake3-cljc {:git/url "https://github.com/rex-sheridan/blake3-cljc"
                                    :git/sha "<full commit sha>"}
```

## Use

```clojure
(require '[blake3.core :as blake3])
(blake3/hash-bytes (.getBytes "abc" "UTF-8")) ; 32-byte digest
(blake3/hash-file (java.io.File. "path/to/file"))
```

Public vars: `digest-bytes`, `stream-buffer-bytes`, `hash-bytes`,
`hash-copy!`, `hash-stream`, `hash-file`.

## Verify

```sh
clojure -M:test                        # JVM
bb test                                # Babashka (exits nonzero on failure)
bb -cp src:test -m blake3.runner # Babashka, without bb.edn
```

A one-liner is handy for interactive checks, but it is not the gate — it
only prints the summary and always exits 0, even on failure:

```sh
bb -cp src:test -e "(require '[blake3.core-test] '[clojure.test :as t]) (t/run-tests 'blake3.core-test)"
```

The suite checks the 21 official BLAKE3-team vectors (input byte `i mod 251`,
lengths 0–102400 incl. 63/64/65 block and 1023/1024/1025 chunk boundaries).

CI (`.github/workflows/test.yml`) runs the suite on both runtimes — the
JVM job via `clojure -M:test`, the Babashka job via the generated
`runner` namespace — on every push and pull request.

## Provenance

Correctness, not throughput, is the goal (~0.31 MiB/s under Babashka).
Consumers who need throughput can use a fast native or Java backing
behind the same API instead of this pure-Clojure implementation.

## License

MIT — see `LICENSE`.

The BLAKE3 algorithm itself is by the BLAKE3 team; their reference
implementation is offered under CC0-1.0/Apache-2.0. This is an
independent pure-Clojure port.
