//! Node IDs of the trie levels and default empty-trie commitments (re-exported via [`crate::constant`]).

use crate::{
    constant::{
        BUCKET_SLOT_ID_MASK, MAIN_TRIE_LEVELS, MAX_BUCKET_SIZE, MAX_SUBTREE_LEVELS,
        MIN_BUCKET_SIZE, NUM_META_BUCKETS,
    },
    types::{get_bfs_level, is_subtree_node, leftmost_node, CommitmentBytes, NodeId},
    Lazy,
};
use banderwagon::{Element, Fr};

pub const ROOT_NODE_ID: NodeId = 0;
pub const STARTING_NODE_ID: [NodeId; MAX_SUBTREE_LEVELS] = [
    leftmost_node(0).unwrap(),
    leftmost_node(1).unwrap(),
    leftmost_node(2).unwrap(),
    leftmost_node(3).unwrap(),
    leftmost_node(4).unwrap(),
];

const _: () = {
    const MAX_ID: u64 =
        STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1] + MAX_BUCKET_SIZE / MIN_BUCKET_SIZE as u64 - 1;
    assert!(
        MAX_ID + 1 == leftmost_node(MAX_SUBTREE_LEVELS as u32).unwrap()
            && MAX_ID <= BUCKET_SLOT_ID_MASK
            && MAX_ID < 1 << 33
    );
};

const fn b512(s: &str) -> CommitmentBytes {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("hex"),
        }
    }
    assert!(s.len() == 128);
    let (b, mut out, mut i) = (s.as_bytes(), [0u8; 64], 0);
    while i < 64 {
        out[i] = (nib(b[i * 2]) << 4) | nib(b[i * 2 + 1]);
        i += 1;
    }
    out
}

/// 0..=6: main-trie defaults `[L0, L1_M, L1_D, L2_M, L2_D, L3_M, L3_D]`, 7..=8: subtree `[ST0, ST1]`.
static DEFAULTS: [CommitmentBytes; 9] = [
    b512("a2f11cbb573b3beba869c4417fd616e550f66feea3edcf6b8979bee66dd18767d744099c52a92477cb2e005ca3665892ce7860ccaf476aa224528837e5732270"),
    b512("b744bfb480faaaaecfb534e10ce111489c89cc43ab90a380ef5eb0f8668b731049cd9f4222b06ca3e41d624b573b83e67a9f251ae7f4e26cd496fd4005fc8c72"),
    b512("866b0fd149ea8e233d295dff7b91af9ac54e82e3083a979e068fe9f5a8747832f59ed53dfd1e939bdcbf9e1bbc87752c8fe8537c662f537ebfde227ce7845659"),
    b512("9ed527e0e507e93c05d5a77184211e6bbf6e1820fdc7cd36387c4d52f8b931182f47ece1ebb6dad09b8b96062bc5241b143e03f36e69ffb83b0ef8d99f818772"),
    b512("1d8d81bcb60ff180ff99c497a8298af38d71d2fbf3c0ffda09b659839e3732612771a485191ab8fe740dc20d1a33c53f8cfbb1c07676d74050de914c0efc7f54"),
    b512("e07db25c34ee2ddb23992be6e8c3a9fc0c3b3c23effd4089cb262524ce64671abc3da78e1f67a926db11faa1385ca8d35aee7905cff1251536c75b73f60ed16b"),
    b512("da260863cc36b265d34f9912c3b98ae7e046ced37bf5eebe1be164695093714efc9e5b23b9ab87c9f7b51e4fec4ea377e4fe44672d70752f7c3522e0f0269555"),
    b512("a7bba7dcf3ad2fbb9fd792f875adad094bb67119f2e83fd751299d9195d7301cfece2bfd0cbc9ce1150cd3a653377c9a038af061a0d8ebe4de54143ffe3cb172"),
    b512("db1c8437754289cd759fa15c051b03950c135a8b67176946020087cdd86f0c2f660ba555b18020f3941854a87060bcf92b39312a63dcd21fc9b629ee6b0ca570"),
];
const META_BOUND: [NodeId; MAIN_TRIE_LEVELS] = [
    STARTING_NODE_ID[0] + 1,
    STARTING_NODE_ID[1] + 1,
    STARTING_NODE_ID[2] + MIN_BUCKET_SIZE as NodeId,
    STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId,
];
const SUBTREE_IDX: [usize; MAX_SUBTREE_LEVELS] = [7, 8, 2, 4, 6];

#[inline]
fn default_idx(node_id: NodeId) -> usize {
    let lvl = get_bfs_level(node_id & BUCKET_SLOT_ID_MASK);
    if is_subtree_node(node_id) {
        SUBTREE_IDX[lvl]
    } else if lvl == 0 {
        0
    } else {
        2 * lvl - usize::from(node_id < META_BOUND[lvl])
    }
}

/// Returns the default commitment for an empty node at `node_id`.
pub fn default_commitment(node_id: NodeId) -> CommitmentBytes {
    DEFAULTS[default_idx(node_id)]
}

/// Scalar field image of [`default_commitment`], precomputed once per process.
pub(crate) fn default_commitment_scalar(node_id: NodeId) -> Fr {
    static SCALARS: Lazy<[Fr; 9]> =
        Lazy::new(|| Element::hash_commitments(&DEFAULTS).try_into().unwrap());
    SCALARS[default_idx(node_id)]
}
