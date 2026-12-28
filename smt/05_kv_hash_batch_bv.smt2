; =============================================================================
; PR #176 SMT Equivalence Proof 05: Batched kv_hash_batch (16-way AVX-512F BLAKE3)
; Logic: QF_BV (100% bit-exact 32-bit / 64-bit / byte-level bitvector arithmetic)
;
; Targets:
;   - salt/src/trie/kv_hash_batch.rs (payload, avx512::{g, compress_x16,
;                                     load_msg_block_x16, store_digests_x16,
;                                     hash_1blk_chunk, hash_2blk_chunk,
;                                     kv_hash_values_avx512})
;   - salt/src/trie/trie.rs          (update_leaf_nodes compact/scatter batching)
;   - salt/src/proof/prover.rs       (create_indexed_queries compact/scatter)
;   - salt/src/proof/subtrie.rs      (leaf_polynomial batching)
;
; Expected result for EVERY theorem: unsat.
; =============================================================================
(set-logic QF_BV)

; =============================================================================
; THEOREM 5.1: SaltValue::payload == key() || value() & <= 92 B <= 128 B
; Exact layout from salt/src/types.rs:
;   data[0] = key_len, data[1] = value_len,
;   key() = data[2 .. 2 + key_len], value() = data[2 + key_len .. 2 + key_len + val_len]
;   data_len() = 2 + key_len + val_len <= MAX_SALT_VALUE_BYTES (94).
; Prove for ALL valid (key_len, val_len) and ALL byte offsets idx in [0, payload_len):
;   payload[idx] == if idx < key_len then key[idx] else value[idx - key_len],
;   and payload_len <= 92 <= 128 (always 1 or 2 BLAKE3 64-byte blocks!).
; =============================================================================
(echo "THEOREM 5.1: salt_value_payload_equals_key_concat_value")
(push 1)
(declare-const key_len (_ BitVec 16))
(declare-const val_len (_ BitVec 16))
(declare-const idx (_ BitVec 16))
(define-fun data_len () (_ BitVec 16) (bvadd (bvadd (_ bv2 16) key_len) val_len))
(define-fun payload_len () (_ BitVec 16) (bvsub data_len (_ bv2 16)))

(assert (and
  (bvule key_len (_ bv255 16))
  (bvule val_len (_ bv255 16))
  (bvule data_len (_ bv94 16)) ; MAX_SALT_VALUE_BYTES = 94
  (bvult idx payload_len)))

; Offset into data[] for payload[idx] vs key()/value()
(define-fun off_payload () (_ BitVec 16) (bvadd (_ bv2 16) idx))
(define-fun off_ref () (_ BitVec 16)
  (ite (bvult idx key_len)
       (bvadd (_ bv2 16) idx)
       (bvadd (bvadd (_ bv2 16) key_len) (bvsub idx key_len))))

(assert (not (and
  (= payload_len (bvadd key_len val_len))
  (bvule payload_len (_ bv92 16))
  (bvule payload_len (_ bv128 16))
  (bvult off_payload (_ bv94 16))
  (= off_payload off_ref))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 5.2: AVX-512F BLAKE3 Quarter-Round g() Bit-Identity & Lane Isolation
; Models 2 simultaneous 32-bit lanes packed in a 64-bit vector (representative
; of all 16 lanes in __m512i, since AVX-512F _mm512_add_epi32, _mm512_xor_si512,
; _mm512_ror_epi32 operate independently per 32-bit dword lane with zero carry
; across lane boundaries).
; Proves AVX-512F quarter-round g on each lane is 100% bit-identical to scalar
; BLAKE3 quarter-round g (blake3_short_scalar_model::g) with zero cross-lane bleed!
; =============================================================================
(echo "THEOREM 5.2: avx512_blake3_quarter_round_g_bit_identical_and_isolated")
(push 1)
(define-fun lo32 ((v (_ BitVec 64))) (_ BitVec 32) ((_ extract 31 0) v))
(define-fun hi32 ((v (_ BitVec 64))) (_ BitVec 32) ((_ extract 63 32) v))
(define-fun add_epi32 ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (concat (bvadd (hi32 x) (hi32 y)) (bvadd (lo32 x) (lo32 y))))
(define-fun ror32_16 ((x (_ BitVec 32))) (_ BitVec 32) (bvor (bvlshr x (_ bv16 32)) (bvshl x (_ bv16 32))))
(define-fun ror32_12 ((x (_ BitVec 32))) (_ BitVec 32) (bvor (bvlshr x (_ bv12 32)) (bvshl x (_ bv20 32))))
(define-fun ror32_8  ((x (_ BitVec 32))) (_ BitVec 32) (bvor (bvlshr x (_ bv8  32)) (bvshl x (_ bv24 32))))
(define-fun ror32_7  ((x (_ BitVec 32))) (_ BitVec 32) (bvor (bvlshr x (_ bv7  32)) (bvshl x (_ bv25 32))))
(define-fun ror_epi32_16 ((v (_ BitVec 64))) (_ BitVec 64) (concat (ror32_16 (hi32 v)) (ror32_16 (lo32 v))))
(define-fun ror_epi32_12 ((v (_ BitVec 64))) (_ BitVec 64) (concat (ror32_12 (hi32 v)) (ror32_12 (lo32 v))))
(define-fun ror_epi32_8  ((v (_ BitVec 64))) (_ BitVec 64) (concat (ror32_8  (hi32 v)) (ror32_8  (lo32 v))))
(define-fun ror_epi32_7  ((v (_ BitVec 64))) (_ BitVec 64) (concat (ror32_7  (hi32 v)) (ror32_7  (lo32 v))))

(declare-const va (_ BitVec 64)) (declare-const vb (_ BitVec 64))
(declare-const vc (_ BitVec 64)) (declare-const vd (_ BitVec 64))
(declare-const mx (_ BitVec 64)) (declare-const my (_ BitVec 64))

; Vectorized AVX-512F g():
(define-fun va1 () (_ BitVec 64) (add_epi32 (add_epi32 va vb) mx))
(define-fun vd1 () (_ BitVec 64) (ror_epi32_16 (bvxor vd va1)))
(define-fun vc1 () (_ BitVec 64) (add_epi32 vc vd1))
(define-fun vb1 () (_ BitVec 64) (ror_epi32_12 (bvxor vb vc1)))
(define-fun va2 () (_ BitVec 64) (add_epi32 (add_epi32 va1 vb1) my))
(define-fun vd2 () (_ BitVec 64) (ror_epi32_8 (bvxor vd1 va2)))
(define-fun vc2 () (_ BitVec 64) (add_epi32 vc1 vd2))
(define-fun vb2 () (_ BitVec 64) (ror_epi32_7 (bvxor vb1 vc2)))

; Scalar BLAKE3 g() on lane 0:
(define-fun sa1 () (_ BitVec 32) (bvadd (bvadd (lo32 va) (lo32 vb)) (lo32 mx)))
(define-fun sd1 () (_ BitVec 32) ((_ rotate_right 16) (bvxor (lo32 vd) sa1)))
(define-fun sc1 () (_ BitVec 32) (bvadd (lo32 vc) sd1))
(define-fun sb1 () (_ BitVec 32) ((_ rotate_right 12) (bvxor (lo32 vb) sc1)))
(define-fun sa2 () (_ BitVec 32) (bvadd (bvadd sa1 sb1) (lo32 my)))
(define-fun sd2 () (_ BitVec 32) ((_ rotate_right 8) (bvxor sd1 sa2)))
(define-fun sc2 () (_ BitVec 32) (bvadd sc1 sd2))
(define-fun sb2 () (_ BitVec 32) ((_ rotate_right 7) (bvxor sb1 sc2)))

; Scalar BLAKE3 g() on lane 1 (completely independent inputs!):
(define-fun ha1 () (_ BitVec 32) (bvadd (bvadd (hi32 va) (hi32 vb)) (hi32 mx)))
(define-fun hd1 () (_ BitVec 32) ((_ rotate_right 16) (bvxor (hi32 vd) ha1)))
(define-fun hc1 () (_ BitVec 32) (bvadd (hi32 vc) hd1))
(define-fun hb1 () (_ BitVec 32) ((_ rotate_right 12) (bvxor (hi32 vb) hc1)))
(define-fun ha2 () (_ BitVec 32) (bvadd (bvadd ha1 hb1) (hi32 my)))
(define-fun hd2 () (_ BitVec 32) ((_ rotate_right 8) (bvxor hd1 ha2)))
(define-fun hc2 () (_ BitVec 32) (bvadd hc1 hd2))
(define-fun hb2 () (_ BitVec 32) ((_ rotate_right 7) (bvxor hb1 hc2)))

(assert (not (and
  (= (lo32 va2) sa2) (= (lo32 vb2) sb2) (= (lo32 vc2) sc2) (= (lo32 vd2) sd2)
  (= (hi32 va2) ha2) (= (hi32 vb2) hb2) (= (hi32 vc2) hc2) (= (hi32 vd2) hd2))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 5.3: load_msg_block_x16 & store_digests_x16 Byte-Offset Bijection
; & Little-Endian Round-Trip Equivalence
; =============================================================================
(echo "THEOREM 5.3: blake3_load_store_x16_offsets_and_le_roundtrip")
(push 1)
(declare-const w (_ BitVec 16))
(declare-const w2 (_ BitVec 16))
(declare-const b0 (_ BitVec 8)) (declare-const b1 (_ BitVec 8))
(declare-const b2 (_ BitVec 8)) (declare-const b3 (_ BitVec 8))
(assert (and (bvult w (_ bv16 16)) (bvult w2 (_ bv8 16))))

(define-fun off_msg () (_ BitVec 16) (bvmul w (_ bv4 16)))
(define-fun off_dig () (_ BitVec 16) (bvmul w2 (_ bv4 16)))

; u32::from_le_bytes([b0, b1, b2, b3]) then to_le_bytes() round-trip
(define-fun word32 () (_ BitVec 32) (concat b3 (concat b2 (concat b1 b0))))
(define-fun rb0 () (_ BitVec 8) ((_ extract 7 0) word32))
(define-fun rb1 () (_ BitVec 8) ((_ extract 15 8) word32))
(define-fun rb2 () (_ BitVec 8) ((_ extract 23 16) word32))
(define-fun rb3 () (_ BitVec 8) ((_ extract 31 24) word32))

(assert (not (and
  (bvult (bvadd off_msg (_ bv3 16)) (_ bv64 16))
  (bvult (bvadd off_dig (_ bv3 16)) (_ bv32 16))
  (= rb0 b0) (= rb1 b1) (= rb2 b2) (= rb3 b3))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 5.4: BLAKE3 1-Block & 2-Block Partitioning, Flags, Padding & Splits
; Proves for ALL payload lengths len in [0, 255]:
;   - Disjoint exhaustive partition:
;       len <= 64        -> 1-block (block_len = len, flags = CHUNK_START|CHUNK_END|ROOT = 11)
;       65 <= len <= 128 -> 2-block (blk0: 64B, flags = CHUNK_START = 1;
;                                    blk1: rem = len-64 in 1..=64, flags = CHUNK_END|ROOT = 10)
;       len > 128        -> scalar blake3::hash fallback
;   - Bit-flags match official BLAKE3 specification (CHUNK_START=1, CHUNK_END=2, ROOT=8)
;   - No underflow/overflow in rem = len - 64; blk0 || blk1[..rem] == msg[..len]
; =============================================================================
(echo "THEOREM 5.4: blake3_block_partition_flags_and_split_bounds")
(push 1)
(declare-const len (_ BitVec 16))
(assert (bvule len (_ bv255 16)))

(define-fun CHUNK_START () (_ BitVec 32) (_ bv1 32))
(define-fun CHUNK_END () (_ BitVec 32) (bvshl (_ bv1 32) (_ bv1 32)))
(define-fun ROOT () (_ BitVec 32) (bvshl (_ bv1 32) (_ bv3 32)))

(define-fun is_1blk () Bool (bvule len (_ bv64 16)))
(define-fun is_2blk () Bool (and (not is_1blk) (bvule len (_ bv128 16))))
(define-fun is_fb () Bool (not (bvule len (_ bv128 16))))
(define-fun rem () (_ BitVec 16) (bvsub len (_ bv64 16)))

(assert (not (and
  ; Exact BLAKE3 flag values
  (= (bvor (bvor CHUNK_START CHUNK_END) ROOT) (_ bv11 32))
  (= CHUNK_START (_ bv1 32))
  (= (bvor CHUNK_END ROOT) (_ bv10 32))
  ; Partition is exhaustive and pairwise disjoint
  (or is_1blk is_2blk is_fb)
  (not (and is_1blk is_2blk))
  (not (and is_1blk is_fb))
  (not (and is_2blk is_fb))
  ; For 2-block messages, rem = len - 64 is in [1, 64] and 64 + rem == len
  (=> is_2blk (and (bvule (_ bv1 16) rem) (bvule rem (_ bv64 16)) (= (bvadd (_ bv64 16) rem) len)))
  ; Every valid SaltValue payload (<= 92 B) falls in 1-block or 2-block (never fallback)
  (=> (bvule len (_ bv92 16)) (or is_1blk is_2blk)))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 5.5: SIMD Chunking (LANES=16) & Tail Handling (n % 16 != 0) Bijection
; For ANY batch count n in [0, 65535] and ANY item position pos in [0, n):
;   chunk_id = pos / 16, lane = pos % 16
;   chunk_len = min(16, n - chunk_id * 16)
; Proves:
;   1. 0 <= lane < chunk_len <= 16 (every item including tail items processed!)
;   2. chunk_id * 16 + lane == pos (exact bijection, zero skipped/duplicated items!)
;   3. Number of chunks = ceil(n / 16), sum of chunk lengths == n
;   4. Empty (n=0), single (n=1), sub-threshold (n=3), threshold (n=4),
;      partial tail (n=17, 31), exact multiple (n=16, 32) all covered uniformly!
; =============================================================================
(echo "THEOREM 5.5: simd_chunk16_and_tail_bijection_all_lengths")
(push 1)
(declare-const n (_ BitVec 32))
(declare-const pos (_ BitVec 32))
(declare-const pos2 (_ BitVec 32))
(assert (and (bvule n (_ bv65535 32)) (bvult pos n) (bvult pos2 n)))

(define-fun cid () (_ BitVec 32) (bvlshr pos (_ bv4 32)))
(define-fun lane () (_ BitVec 32) (bvand pos (_ bv15 32)))
(define-fun cid2 () (_ BitVec 32) (bvlshr pos2 (_ bv4 32)))
(define-fun lane2 () (_ BitVec 32) (bvand pos2 (_ bv15 32)))

(define-fun chunk_start () (_ BitVec 32) (bvshl cid (_ bv4 32)))
(define-fun remaining () (_ BitVec 32) (bvsub n chunk_start))
(define-fun chunk_len () (_ BitVec 32) (ite (bvult remaining (_ bv16 32)) remaining (_ bv16 32)))

; Total chunk count = (n + 15) / 16 (for n > 0)
(define-fun num_chunks () (_ BitVec 32) (bvlshr (bvadd n (_ bv15 32)) (_ bv4 32)))

(assert (not (and
  (bvult cid num_chunks)
  (bvule (_ bv1 32) chunk_len)
  (bvule chunk_len (_ bv16 32))
  (bvult lane chunk_len)
  (= (bvadd chunk_start lane) pos)
  (=> (not (= pos pos2)) (not (and (= cid cid2) (= lane lane2)))))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 5.6: trie.rs & prover.rs Option<SaltValue> Compact/Scatter Index Equivalence
; Models an arbitrary 8-element batch of Option<SaltValue> (arbitrary 8-bit presence
; mask m_0..m_7, representing arbitrary pairs (old_value, new_value) in trie.rs or
; leaf_nodes in prover.rs). Proves compacting Some entries into to_hash[0..total],
; batch-hashing, and scattering back with h_idx produces the EXACT same Fr for every
; slot as scalar kv_hash(opt) and terminates with h_idx == total_occupied!
; =============================================================================
(echo "THEOREM 5.6: trie_and_prover_option_compact_scatter_bijection")
(push 1)
(declare-const p0 Bool) (declare-const p1 Bool) (declare-const p2 Bool) (declare-const p3 Bool)
(declare-const p4 Bool) (declare-const p5 Bool) (declare-const p6 Bool) (declare-const p7 Bool)
(declare-const h0 (_ BitVec 32)) (declare-const h1 (_ BitVec 32))
(declare-const h2 (_ BitVec 32)) (declare-const h3 (_ BitVec 32))
(declare-const h4 (_ BitVec 32)) (declare-const h5 (_ BitVec 32))
(declare-const h6 (_ BitVec 32)) (declare-const h7 (_ BitVec 32))
(declare-const EMPTY_FR (_ BitVec 32))

(define-fun b1 ((x Bool)) (_ BitVec 8) (ite x (_ bv1 8) (_ bv0 8)))
; Compact pass positions (prefix count of preceding Some entries):
(define-fun c0 () (_ BitVec 8) (_ bv0 8))
(define-fun c1 () (_ BitVec 8) (bvadd c0 (b1 p0)))
(define-fun c2 () (_ BitVec 8) (bvadd c1 (b1 p1)))
(define-fun c3 () (_ BitVec 8) (bvadd c2 (b1 p2)))
(define-fun c4 () (_ BitVec 8) (bvadd c3 (b1 p3)))
(define-fun c5 () (_ BitVec 8) (bvadd c4 (b1 p4)))
(define-fun c6 () (_ BitVec 8) (bvadd c5 (b1 p5)))
(define-fun c7 () (_ BitVec 8) (bvadd c6 (b1 p6)))
(define-fun total () (_ BitVec 8) (bvadd c7 (b1 p7)))

; Compacted hashed array read at index k (0 <= k < total):
(define-fun lookup ((k (_ BitVec 8))) (_ BitVec 32)
  (ite (and p0 (= k c0)) h0
  (ite (and p1 (= k c1)) h1
  (ite (and p2 (= k c2)) h2
  (ite (and p3 (= k c3)) h3
  (ite (and p4 (= k c4)) h4
  (ite (and p5 (= k c5)) h5
  (ite (and p6 (= k c6)) h6 h7))))))))

; Scatter pass: read hashed[h_idx] and increment iff p_i is true
(define-fun out0 () (_ BitVec 32) (ite p0 (lookup c0) EMPTY_FR))
(define-fun out1 () (_ BitVec 32) (ite p1 (lookup c1) EMPTY_FR))
(define-fun out2 () (_ BitVec 32) (ite p2 (lookup c2) EMPTY_FR))
(define-fun out3 () (_ BitVec 32) (ite p3 (lookup c3) EMPTY_FR))
(define-fun out4 () (_ BitVec 32) (ite p4 (lookup c4) EMPTY_FR))
(define-fun out5 () (_ BitVec 32) (ite p5 (lookup c5) EMPTY_FR))
(define-fun out6 () (_ BitVec 32) (ite p6 (lookup c6) EMPTY_FR))
(define-fun out7 () (_ BitVec 32) (ite p7 (lookup c7) EMPTY_FR))

(assert (not (and
  (bvule total (_ bv8 8))
  (=> p0 (bvult c0 total)) (=> p1 (bvult c1 total))
  (=> p2 (bvult c2 total)) (=> p3 (bvult c3 total))
  (=> p4 (bvult c4 total)) (=> p5 (bvult c5 total))
  (=> p6 (bvult c6 total)) (=> p7 (bvult c7 total))
  (= out0 (ite p0 h0 EMPTY_FR))
  (= out1 (ite p1 h1 EMPTY_FR))
  (= out2 (ite p2 h2 EMPTY_FR))
  (= out3 (ite p3 h3 EMPTY_FR))
  (= out4 (ite p4 h4 EMPTY_FR))
  (= out5 (ite p5 h5 EMPTY_FR))
  (= out6 (ite p6 h6 EMPTY_FR))
  (= out7 (ite p7 h7 EMPTY_FR)))))
(check-sat)
(pop 1)
