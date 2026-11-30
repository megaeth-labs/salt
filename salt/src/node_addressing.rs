//! Node ids of the trie's levels and the commitments of an empty trie. Public through
//! [`crate::constant`].

use crate::{
    constant::{
        BUCKET_SLOT_ID_MASK, MAIN_TRIE_LEVELS, MAX_BUCKET_SIZE, MAX_SUBTREE_LEVELS,
        MIN_BUCKET_SIZE, NUM_META_BUCKETS,
    },
    types::{get_bfs_level, is_subtree_node, leftmost_node, CommitmentBytes, NodeId},
};

/// Node ID of the root node in the main trie.
pub const ROOT_NODE_ID: NodeId = 0;

/// Array of starting node IDs for each trie level.
///
/// Since the SALT trie is always full, nodes can be flattened to an array.
/// The ID of the leftmost node at level i is calculated as: sum(256^j) for j in 0..i
///
/// - Level 0: 0 (just the root)
/// - Level 1: 1 (after 1 node at level 0)
/// - Level 2: 257 (after 1 + 256 nodes)
/// - Level 3: 65,793 (after 1 + 256 + 65,536 nodes)
/// - Level 4: 16,843,009 (after 1 + 256 + 65,536 + 16,777,216 nodes)
///
/// Typed as [`NodeId`] rather than `usize`: the entries fit in a `u32`, but the
/// subtree-local numbers they are subtracted from do not (at `MAX_BUCKET_SIZE` the
/// deepest one is above `u32::MAX`). Keeping the table in the node-id type makes
/// level arithmetic on a `usize` fail to compile instead of silently truncating
/// on 32-bit targets.
pub const STARTING_NODE_ID: [NodeId; MAX_SUBTREE_LEVELS] = [
    leftmost_node(0).unwrap(), // 0
    leftmost_node(1).unwrap(), // 1
    leftmost_node(2).unwrap(), // 257
    leftmost_node(3).unwrap(), // 65793
    leftmost_node(4).unwrap(), // 16843009
];

// The node numbering must hold a maximally expanded bucket: checked at compile time.
const _: () = {
    // That bucket's segments fill the deepest subtree level exactly: its last node
    // is the one just before a sixth level would begin, so the ceiling has no slack
    // and a wrong level base fails to compile here.
    const MAX_SUBTREE_NODE_ID: u64 =
        STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1] + MAX_BUCKET_SIZE / MIN_BUCKET_SIZE as u64 - 1;
    assert!(MAX_SUBTREE_NODE_ID + 1 == leftmost_node(MAX_SUBTREE_LEVELS as u32).unwrap());
    // And that node must not bleed into the bucket-id bits of a `NodeId`.
    assert!(MAX_SUBTREE_NODE_ID <= BUCKET_SLOT_ID_MASK);
    // The tighter limit is bit 33: `proof::shape::encode_parent` tags a node id with
    // a subtree level in bits 33-35, and `is_encoded_node` reads any id with one of
    // those bits set as tagged, so no subtree-local number may reach them.
    assert!(MAX_SUBTREE_NODE_ID < 1 << 33);
};

/// Macro to convert a 128-character hex string into a [u8; 64] array at compile time.
/// Used for embedding precomputed cryptographic commitments.
macro_rules! b512 {
    ($s:literal) => {{
        const _: () = assert!(
            $s.len() == 128,
            "Hex string must be exactly 128 characters long"
        );

        const RESULT: [u8; 64] = {
            let s = $s.as_bytes();
            let mut commitment = [0u8; 64];
            let mut i = 0;

            // Process each byte pair at compile time
            while i < 64 {
                // Get high and low nibble characters
                let hi = s[i * 2];
                let lo = s[i * 2 + 1];
                let hi_val = hex_char_to_u8(hi);
                let lo_val = hex_char_to_u8(lo);
                // Combine into one byte
                commitment[i] = (hi_val << 4) | lo_val;
                i += 1;
            }
            commitment
        };

        /// Converts a single hex character to its 4-bit value (const fn)
        const fn hex_char_to_u8(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("Invalid hex character"),
            }
        }

        RESULT
    }};
}

/// Get the default commitment for an empty node at the specified position.
///
/// These commitments are precomputed for performance and represent
/// the cryptographic hash of an empty trie at each level. This allows
/// efficient validation without recomputing empty subtree hashes.
///
/// The commitments differ based on:
/// - Node level in the trie
/// - Position relative to metadata/data bucket boundary (at NUM_META_BUCKETS)
///
/// For implementation details, see the test case `trie_level_default_commitment`
/// in ../salt/src/trie/trie.rs.
pub fn default_commitment(node_id: NodeId) -> CommitmentBytes {
    // Precomputed commitments for each level of an empty SALT main trie.
    // Each entry contains: (boundary_position, left_commitment, right_commitment)
    // where left is for positions < boundary, right is for positions >= boundary.
    static DEFAULT_COMMITMENT_AT_LEVEL: [(NodeId, CommitmentBytes, CommitmentBytes); MAIN_TRIE_LEVELS] = [
        (
            STARTING_NODE_ID[0] + 1,
            b512!("a2f11cbb573b3beba869c4417fd616e550f66feea3edcf6b8979bee66dd18767d744099c52a92477cb2e005ca3665892ce7860ccaf476aa224528837e5732270"),
            b512!("a2f11cbb573b3beba869c4417fd616e550f66feea3edcf6b8979bee66dd18767d744099c52a92477cb2e005ca3665892ce7860ccaf476aa224528837e5732270"),
        ),
        (
            STARTING_NODE_ID[1] + 1,
            b512!("b744bfb480faaaaecfb534e10ce111489c89cc43ab90a380ef5eb0f8668b731049cd9f4222b06ca3e41d624b573b83e67a9f251ae7f4e26cd496fd4005fc8c72"),
            b512!("866b0fd149ea8e233d295dff7b91af9ac54e82e3083a979e068fe9f5a8747832f59ed53dfd1e939bdcbf9e1bbc87752c8fe8537c662f537ebfde227ce7845659"),
        ),
        (
            STARTING_NODE_ID[2] + MIN_BUCKET_SIZE as NodeId,
            b512!("9ed527e0e507e93c05d5a77184211e6bbf6e1820fdc7cd36387c4d52f8b931182f47ece1ebb6dad09b8b96062bc5241b143e03f36e69ffb83b0ef8d99f818772"),
            b512!("1d8d81bcb60ff180ff99c497a8298af38d71d2fbf3c0ffda09b659839e3732612771a485191ab8fe740dc20d1a33c53f8cfbb1c07676d74050de914c0efc7f54"),
        ),
        (
            STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId,
            b512!("e07db25c34ee2ddb23992be6e8c3a9fc0c3b3c23effd4089cb262524ce64671abc3da78e1f67a926db11faa1385ca8d35aee7905cff1251536c75b73f60ed16b"),
            b512!("da260863cc36b265d34f9912c3b98ae7e046ced37bf5eebe1be164695093714efc9e5b23b9ab87c9f7b51e4fec4ea377e4fe44672d70752f7c3522e0f0269555"),
        ),
    ];

    // Precomputed commitments for each level of an empty SALT bucket subtree.
    // These are used when a bucket has expanded beyond MIN_BUCKET_SIZE.
    static SUBTREE_DEFAULT_COMMITMENT: [CommitmentBytes; MAX_SUBTREE_LEVELS] = [
        b512!("a7bba7dcf3ad2fbb9fd792f875adad094bb67119f2e83fd751299d9195d7301cfece2bfd0cbc9ce1150cd3a653377c9a038af061a0d8ebe4de54143ffe3cb172"),
        b512!("db1c8437754289cd759fa15c051b03950c135a8b67176946020087cdd86f0c2f660ba555b18020f3941854a87060bcf92b39312a63dcd21fc9b629ee6b0ca570"),
        b512!("866b0fd149ea8e233d295dff7b91af9ac54e82e3083a979e068fe9f5a8747832f59ed53dfd1e939bdcbf9e1bbc87752c8fe8537c662f537ebfde227ce7845659"),
        b512!("1d8d81bcb60ff180ff99c497a8298af38d71d2fbf3c0ffda09b659839e3732612771a485191ab8fe740dc20d1a33c53f8cfbb1c07676d74050de914c0efc7f54"),
        b512!("da260863cc36b265d34f9912c3b98ae7e046ced37bf5eebe1be164695093714efc9e5b23b9ab87c9f7b51e4fec4ea377e4fe44672d70752f7c3522e0f0269555"),
    ];

    let level = get_bfs_level(node_id & BUCKET_SLOT_ID_MASK as NodeId);

    if is_subtree_node(node_id) {
        SUBTREE_DEFAULT_COMMITMENT[level]
    } else if node_id < DEFAULT_COMMITMENT_AT_LEVEL[level].0 {
        DEFAULT_COMMITMENT_AT_LEVEL[level].1
    } else {
        DEFAULT_COMMITMENT_AT_LEVEL[level].2
    }
}
