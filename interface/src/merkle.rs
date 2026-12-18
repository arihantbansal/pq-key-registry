//! Merkle commitment to the key set.
//!
//! ```text
//! leaf      = SHA256(tag(LEAF_TAG) || scheme_id:u16le || key_index:u16le || SHA256(pk))
//! node      = SHA256(tag(NODE_TAG) || left || right)
//! empty     = [0u8; 32]          (unused leaves)
//! tree_root = the node at level TREE_HEIGHT
//! root      = SHA256(tag(ROOT_TAG) || wallet || key_set || tree_root)
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`crate::tag_len`]). Tags are distinct, so a
//! leaf can never be reinterpreted as an inner node. `root` is the value
//! registered on chain: it binds the wallet, so it is valid for one wallet
//! only, and the [encoded key set](crate::key_set), so it fixes which key
//! sits at each leaf and that every other leaf is empty. The tree has fixed
//! height [`TREE_HEIGHT`]; a proof is exactly `TREE_HEIGHT` siblings, ordered
//! from the leaf upwards. A [compact proof](compress_proof) leaves out the
//! siblings that the key set implies are empty subtrees.

use {
    crate::{
        key_set::EncodedKeySet,
        scheme::{SchemeId, NUM_LEAVES, TREE_HEIGHT},
        tag_len,
    },
    solana_hash::Hash,
    solana_sha256_hasher::hashv,
};

pub const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";

/// Value of an unused leaf.
pub const EMPTY_LEAF: Hash = Hash::new_from_array([0u8; 32]);

/// The all-zero root, which `Create` and `Update` reject. It means nothing
/// to the runtime: a real root is a hash output, so the check only catches a
/// client that sends an unset buffer.
pub const ZERO_ROOT: Hash = Hash::new_from_array([0u8; 32]);

pub type MerkleProof = [Hash; TREE_HEIGHT];

pub fn public_key_hash(public_key: &[u8]) -> Hash {
    hashv(&[public_key])
}

pub fn leaf_hash(scheme: SchemeId, key_index: u16, public_key_hash: &Hash) -> Hash {
    hashv(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
        &key_index.to_le_bytes(),
        public_key_hash.as_ref(),
    ])
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    hashv(&[&tag_len(NODE_TAG), NODE_TAG, left.as_ref(), right.as_ref()])
}

/// The registered root of a tree: binds the wallet and the encoded key set.
pub fn registered_root(wallet: &[u8; 32], key_set: &EncodedKeySet, tree_root: &Hash) -> Hash {
    hashv(&[
        &tag_len(ROOT_TAG),
        ROOT_TAG,
        wallet,
        key_set.as_bytes(),
        tree_root.as_ref(),
    ])
}

/// Recomputes the tree root from a leaf, its index and its sibling path, or
/// `None` if `leaf_index` is not a leaf of the tree.
pub fn tree_root_from_proof(leaf: &Hash, leaf_index: usize, proof: &MerkleProof) -> Option<Hash> {
    if leaf_index >= NUM_LEAVES {
        return None;
    }
    let mut acc = *leaf;
    let mut idx = leaf_index;
    for sibling in proof {
        acc = if idx & 1 == 0 {
            node_hash(&acc, sibling)
        } else {
            node_hash(sibling, &acc)
        };
        idx >>= 1;
    }
    Some(acc)
}

/// The check the patched runtime makes before accepting a key for `wallet`:
/// the key set commits to `(scheme, key_index)`, and the key's leaf, at the
/// index the key set assigns it, leads through `proof` to a tree whose
/// registered root is `root`.
pub fn verify_key(
    root: &Hash,
    wallet: &[u8; 32],
    key_set: &EncodedKeySet,
    scheme: SchemeId,
    key_index: u16,
    public_key_hash: &Hash,
    proof: &MerkleProof,
) -> bool {
    let Some(leaf_index) = key_set.leaf_index(scheme, key_index) else {
        return false;
    };
    let leaf = leaf_hash(scheme, key_index, public_key_hash);
    let Some(tree_root) = tree_root_from_proof(&leaf, leaf_index, proof) else {
        return false;
    };
    registered_root(wallet, key_set, &tree_root) == *root
}

/// `EMPTY_SUBTREE_HASHES[i]` is the root of a subtree of height `i` whose
/// leaves are all [`EMPTY_LEAF`]: `[0] = EMPTY_LEAF`, `[i + 1] =
/// node_hash([i], [i])`. Constants, so a verifier spends no hash on them;
/// a test recomputes them with [`node_hash`], and Python's `hashlib` gives
/// the same values.
pub const EMPTY_SUBTREE_HASHES: [Hash; TREE_HEIGHT] = [
    EMPTY_LEAF,
    Hash::new_from_array([
        0x18, 0xee, 0xc2, 0x29, 0x46, 0xd4, 0x29, 0x68, 0x0b, 0x28, 0x88, 0x94, 0x82, 0x13, 0xaf,
        0x05, 0x56, 0x0b, 0xfb, 0xd6, 0x00, 0x04, 0xf0, 0xf9, 0xe6, 0x4f, 0x4d, 0x78, 0xe3, 0xba,
        0xa7, 0xdc,
    ]),
    Hash::new_from_array([
        0x22, 0x9c, 0x4b, 0x78, 0x40, 0x24, 0x57, 0xae, 0xbc, 0x5e, 0x69, 0x45, 0xbc, 0x4f, 0x97,
        0xa0, 0x4d, 0xd5, 0xd2, 0x4f, 0x38, 0x62, 0x76, 0x16, 0x3b, 0xbb, 0xf9, 0xcd, 0x4e, 0x12,
        0x50, 0xdb,
    ]),
    Hash::new_from_array([
        0x43, 0x6a, 0x36, 0x27, 0xe4, 0xdc, 0xc5, 0x80, 0x8b, 0x94, 0x9a, 0x5a, 0x9c, 0x2c, 0x46,
        0x89, 0xa3, 0x0c, 0xa2, 0x96, 0x8a, 0x98, 0xde, 0x1d, 0x5a, 0x8f, 0xe2, 0xb6, 0x56, 0x56,
        0xa0, 0x51,
    ]),
    Hash::new_from_array([
        0x13, 0x46, 0xbe, 0xdc, 0x40, 0x4d, 0x19, 0xea, 0x80, 0x89, 0x9f, 0x41, 0x72, 0xf0, 0x53,
        0x7c, 0x79, 0x25, 0xb4, 0x95, 0x6e, 0xc5, 0xdf, 0x85, 0xa0, 0xb6, 0x2c, 0x82, 0x20, 0x87,
        0x38, 0xbd,
    ]),
];

/// Whether the sibling of `leaf_index`'s ancestor at `level` covers only
/// empty leaves, given that leaves `0..key_set_len` are the occupied ones.
///
/// Leaves are packed from index 0, so a subtree is empty exactly when it
/// starts at or past `key_set_len`. Its hash is then
/// `EMPTY_SUBTREE_HASHES[level]`, which the key set already implies, so a
/// [compact proof](compress_proof) leaves it out. `false` for a `level` at
/// or above [`TREE_HEIGHT`], where there is no sibling.
pub fn is_empty_sibling_subtree(key_set_len: usize, leaf_index: usize, level: usize) -> bool {
    if level >= TREE_HEIGHT || leaf_index >= NUM_LEAVES {
        return false;
    }
    let Ok(shift) = u32::try_from(level) else {
        return false;
    };
    let Some(sibling_start) = leaf_index
        .checked_shr(shift)
        .and_then(|i| (i ^ 1).checked_shl(shift))
    else {
        return false;
    };
    sibling_start >= key_set_len
}

/// The number of siblings in the compact proof of `leaf_index`, the ones
/// that are not implied empty, or `None` if the key set leaves that leaf
/// empty. At most `ceil(log2(key_set.len()))`, reached at leaf 0.
pub fn compact_proof_len(key_set: &EncodedKeySet, leaf_index: usize) -> Option<usize> {
    let n = key_set.len();
    if leaf_index >= n {
        return None;
    }
    Some(
        (0..TREE_HEIGHT)
            .filter(|&level| !is_empty_sibling_subtree(n, leaf_index, level))
            .count(),
    )
}

/// A [`MerkleProof`] without the siblings the key set implies are empty:
/// the non-empty siblings only, still ordered from the leaf upwards. The
/// tree and the registered root are unchanged; this is only a shorter
/// witness for them, which [`expand_compact_proof`] turns back into the full
/// proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactMerkleProof {
    len: u8,
    /// `siblings[len..]` stay zero, so equal proofs compare equal.
    siblings: [Hash; TREE_HEIGHT],
}

impl CompactMerkleProof {
    pub fn as_slice(&self) -> &[Hash] {
        &self.siblings[..self.len as usize]
    }
}

/// Drops the siblings of `full` that the key set implies are empty, or
/// returns `None` if `leaf_index` is not an occupied leaf or if any of those
/// siblings is not the empty-subtree hash, in which case `full` is not a
/// proof in a tree built for this key set.
pub fn compress_proof(
    key_set: &EncodedKeySet,
    leaf_index: usize,
    full: &MerkleProof,
) -> Option<CompactMerkleProof> {
    let n = key_set.len();
    let len = compact_proof_len(key_set, leaf_index)?;
    let mut siblings = [EMPTY_LEAF; TREE_HEIGHT];
    let mut slots = siblings.iter_mut();
    for ((level, sibling), empty) in full.iter().enumerate().zip(EMPTY_SUBTREE_HASHES) {
        if is_empty_sibling_subtree(n, leaf_index, level) {
            if *sibling != empty {
                return None;
            }
        } else {
            *slots.next()? = *sibling;
        }
    }
    Some(CompactMerkleProof {
        // At most TREE_HEIGHT.
        len: len as u8,
        siblings,
    })
}

/// Rebuilds the full proof of `leaf_index` from its compact siblings, or
/// returns `None` if `leaf_index` is not an occupied leaf or `compact` does
/// not have exactly [`compact_proof_len`] siblings (too few or too many).
pub fn expand_compact_proof(
    key_set: &EncodedKeySet,
    leaf_index: usize,
    compact: &[Hash],
) -> Option<MerkleProof> {
    let n = key_set.len();
    if compact.len() != compact_proof_len(key_set, leaf_index)? {
        return None;
    }
    let mut given = compact.iter();
    let mut proof = EMPTY_SUBTREE_HASHES;
    for (level, p) in proof.iter_mut().enumerate() {
        if !is_empty_sibling_subtree(n, leaf_index, level) {
            *p = *given.next()?;
        }
    }
    Some(proof)
}

/// [`tree_root_from_proof`] for a compact proof.
pub fn tree_root_from_compact_proof(
    key_set: &EncodedKeySet,
    leaf: &Hash,
    leaf_index: usize,
    compact: &[Hash],
) -> Option<Hash> {
    tree_root_from_proof(
        leaf,
        leaf_index,
        &expand_compact_proof(key_set, leaf_index, compact)?,
    )
}

/// [`verify_key`] with a compact proof. Accepts exactly when `verify_key`
/// accepts the expanded proof: a compact proof is only a shorter encoding
/// of the same witness, checked against the same root.
pub fn verify_key_compact(
    root: &Hash,
    wallet: &[u8; 32],
    key_set: &EncodedKeySet,
    scheme: SchemeId,
    key_index: u16,
    public_key_hash: &Hash,
    compact: &[Hash],
) -> bool {
    let Some(leaf_index) = key_set.leaf_index(scheme, key_index) else {
        return false;
    };
    let Some(proof) = expand_compact_proof(key_set, leaf_index, compact) else {
        return false;
    };
    verify_key(
        root,
        wallet,
        key_set,
        scheme,
        key_index,
        public_key_hash,
        &proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_verification() {
        // Two ML-DSA-44 keys: leaf 1 is (MlDsa44, 1). Hand-build its path:
        // sibling leaf 0 at level 0, then arbitrary siblings above.
        let set = [1, 1, 1, 2];
        let set = EncodedKeySet::parse(&set).unwrap();
        let wallet = [5; 32];
        let pk = public_key_hash(b"pk");
        let l0 = Hash::new_from_array([1u8; 32]);
        let l1 = leaf_hash(SchemeId::MlDsa44, 1, &pk);
        let mut proof = [Hash::new_from_array([7u8; 32]); TREE_HEIGHT];
        proof[0] = l0;
        let mut tree_root = node_hash(&l0, &l1);
        for sib in &proof[1..] {
            tree_root = node_hash(&tree_root, sib);
        }
        assert_eq!(tree_root_from_proof(&l1, 1, &proof), Some(tree_root));
        assert_eq!(tree_root_from_proof(&l1, NUM_LEAVES, &proof), None);
        let root = registered_root(&wallet, &set, &tree_root);
        assert!(verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
        // Another wallet, key, scheme or key set does not verify.
        assert!(!verify_key(
            &root,
            &[6; 32],
            &set,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
        let other_pk = public_key_hash(b"other");
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            1,
            &other_pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            0,
            &pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            2,
            &pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa65,
            1,
            &pk,
            &proof
        ));
        let bigger = [1, 1, 1, 3];
        let bigger = EncodedKeySet::parse(&bigger).unwrap();
        assert!(!verify_key(
            &root,
            &wallet,
            &bigger,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
    }

    /// The tags are length-prefixed: computed independently with Python's
    /// `hashlib`.
    #[cfg(feature = "alloc")]
    #[test]
    fn hashes_use_length_prefixed_tags() {
        assert_eq!(
            hex::encode(node_hash(&EMPTY_LEAF, &EMPTY_LEAF)),
            "18eec22946d429680b2888948213af05560bfbd60004f0f9e64f4d78e3baa7dc"
        );
        assert_eq!(
            hex::encode(leaf_hash(
                SchemeId::FnDsaR3_512,
                3,
                &Hash::new_from_array([9; 32])
            )),
            "a2d5a546a6517510ee45ba4fe7cd62d3e06f970c40e7cfa87110f1a29136e0a1"
        );
        let set = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];
        assert_eq!(
            hex::encode(registered_root(
                &[1; 32],
                &EncodedKeySet::parse(&set).unwrap(),
                &Hash::new_from_array([2; 32])
            )),
            "848849b829c231da29a4560875afeadbca472549e5319b5bc55a86f03ff4c536"
        );
    }

    #[test]
    fn leaf_binds_scheme_and_index() {
        let pk = public_key_hash(b"pk");
        assert_ne!(
            leaf_hash(SchemeId::MlDsa44, 0, &pk),
            leaf_hash(SchemeId::MlDsa65, 0, &pk)
        );
        assert_ne!(
            leaf_hash(SchemeId::MlDsa44, 0, &pk),
            leaf_hash(SchemeId::MlDsa44, 1, &pk)
        );
    }

    #[test]
    fn empty_subtree_hashes_match_node_hash() {
        let mut h = EMPTY_LEAF;
        for expected in EMPTY_SUBTREE_HASHES {
            assert_eq!(h, expected);
            h = node_hash(&h, &h);
        }
    }

    /// A tree built the way the keys crate builds it: `layers[0]` holds the
    /// key set's leaves packed from 0, then empty leaves;
    /// `layers[TREE_HEIGHT]` holds the tree root.
    struct Tree {
        layers: [[Hash; NUM_LEAVES]; TREE_HEIGHT + 1],
        /// `(scheme, key_index, public_key_hash)` of each occupied leaf.
        keys: [(SchemeId, u16, Hash); NUM_LEAVES],
    }

    impl Tree {
        fn new(key_set: &EncodedKeySet) -> Self {
            let mut layers = [[EMPTY_LEAF; NUM_LEAVES]; TREE_HEIGHT + 1];
            let mut keys = [(SchemeId::MlDsa44, 0, EMPTY_LEAF); NUM_LEAVES];
            let leaves = key_set
                .entries()
                .flat_map(|(s, count)| (0..u16::from(count)).map(move |k| (s, k)));
            for (i, (scheme, k)) in leaves.enumerate() {
                let (id, ki) = (scheme.to_u16().to_le_bytes(), k.to_le_bytes());
                let pk = public_key_hash(&[id[0], id[1], ki[0], ki[1]]);
                keys[i] = (scheme, k, pk);
                layers[0][i] = leaf_hash(scheme, k, &pk);
            }
            for level in 1..=TREE_HEIGHT {
                let (below, above) = layers.split_at_mut(level);
                let pairs = below.last().unwrap().as_chunks::<2>().0;
                for (node, pair) in above[0].iter_mut().zip(pairs) {
                    *node = node_hash(&pair[0], &pair[1]);
                }
            }
            Self { layers, keys }
        }

        fn root(&self) -> Hash {
            self.layers[TREE_HEIGHT][0]
        }

        fn proof(&self, leaf_index: usize) -> MerkleProof {
            let mut idx = leaf_index;
            core::array::from_fn(|level| {
                let sibling = self.layers[level][idx ^ 1];
                idx >>= 1;
                sibling
            })
        }
    }

    /// `n` keys: ML-DSA-44 `ceil(n / 2)`, FN-DSA-R3-512 the rest.
    fn key_set_bytes(n: u8) -> ([u8; 7], usize) {
        let (a, b) = (n.div_ceil(2), n / 2);
        if b == 0 {
            ([1, 0x01, 0x01, a, 0, 0, 0], 4)
        } else {
            ([2, 0x01, 0x01, a, 0x01, 0x02, b], 7)
        }
    }

    fn flip_byte(hash: Hash, index: usize) -> Hash {
        let mut bytes = hash.to_bytes();
        bytes[index] ^= 1;
        Hash::new_from_array(bytes)
    }

    #[test]
    fn default_key_set_compact_lengths() {
        let set = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];
        let set = EncodedKeySet::parse(&set).unwrap();
        // Leaf 0 needs leaf 1 and the node over leaves 2..4; leaf 2 needs
        // only the node over leaves 0..2. Everything above is empty.
        assert_eq!(compact_proof_len(&set, 0), Some(2));
        assert_eq!(compact_proof_len(&set, 1), Some(2));
        assert_eq!(compact_proof_len(&set, 2), Some(1));
        assert_eq!(compact_proof_len(&set, 3), None);
        assert!(!is_empty_sibling_subtree(3, 0, TREE_HEIGHT));
        assert!(!is_empty_sibling_subtree(3, NUM_LEAVES, 0));
        assert!(!is_empty_sibling_subtree(3, usize::MAX, 1));
    }

    /// Every occupied leaf of every key set size: the compact proof drops
    /// exactly the siblings that are empty in the real tree, round-trips to
    /// the full proof, verifies exactly when the full proof does, and every
    /// malformed or mismatched witness is rejected.
    #[test]
    fn compact_proofs_for_every_leaf_of_every_size() {
        let wallet = [5; 32];
        let mut pairs: usize = 0;
        for n in 1..=NUM_LEAVES as u8 {
            let (bytes, len) = key_set_bytes(n);
            let set = EncodedKeySet::parse(&bytes[..len]).unwrap();
            assert_eq!(set.len(), n as usize);
            let tree = Tree::new(&set);
            let root = registered_root(&wallet, &set, &tree.root());
            let (more_bytes, more_len) = key_set_bytes(n.saturating_add(1).min(32));
            let other_set = EncodedKeySet::parse(&more_bytes[..more_len]).unwrap();
            for leaf in 0..n as usize {
                pairs = pairs.checked_add(1).unwrap();
                let (scheme, k, pk) = tree.keys[leaf];
                assert_eq!(set.leaf_index(scheme, k), Some(leaf));
                let full = tree.proof(leaf);
                assert!(verify_key(&root, &wallet, &set, scheme, k, &pk, &full));

                // Omitted exactly where the real tree has an empty subtree.
                let compact = compress_proof(&set, leaf, &full).unwrap();
                let c = compact.as_slice();
                let mut kept = full
                    .iter()
                    .zip(EMPTY_SUBTREE_HASHES)
                    .enumerate()
                    .filter(|&(level, (sibling, empty))| {
                        let omitted = is_empty_sibling_subtree(n as usize, leaf, level);
                        assert_eq!(
                            omitted,
                            *sibling == empty,
                            "n={n} leaf={leaf} level={level}"
                        );
                        !omitted
                    })
                    .map(|(_, (sibling, _))| sibling);
                assert!(c.iter().eq(kept.by_ref()));
                assert_eq!(compact_proof_len(&set, leaf), Some(c.len()));
                assert!(c.len() <= compact_proof_len(&set, 0).unwrap());

                // Round trip and verification agree with the full proof.
                assert_eq!(expand_compact_proof(&set, leaf, c), Some(full));
                assert_eq!(
                    tree_root_from_compact_proof(&set, &tree.layers[0][leaf], leaf, c),
                    Some(tree.root())
                );
                assert!(verify_key_compact(&root, &wallet, &set, scheme, k, &pk, c));

                // A flipped bit in any sibling.
                for j in 0..c.len() {
                    let mut bad = compact;
                    bad.siblings[j] = flip_byte(bad.siblings[j], j);
                    assert!(!verify_key_compact(
                        &root,
                        &wallet,
                        &set,
                        scheme,
                        k,
                        &pk,
                        bad.as_slice()
                    ));
                }
                // One sibling too many, whatever its value, or one too few.
                let mut longer = [EMPTY_LEAF; TREE_HEIGHT + 1];
                longer[..c.len()].copy_from_slice(c);
                for extra in [EMPTY_LEAF, EMPTY_SUBTREE_HASHES[c.len().min(4)], full[0]] {
                    longer[c.len()] = extra;
                    let longer = &longer[..=c.len()];
                    assert_eq!(expand_compact_proof(&set, leaf, longer), None);
                    assert!(!verify_key_compact(
                        &root, &wallet, &set, scheme, k, &pk, longer
                    ));
                }
                if let Some((_, shorter)) = c.split_last() {
                    assert_eq!(expand_compact_proof(&set, leaf, shorter), None);
                    assert!(!verify_key_compact(
                        &root, &wallet, &set, scheme, k, &pk, shorter
                    ));
                }
                // Another wallet, key, index, scheme or key set.
                assert!(!verify_key_compact(
                    &root, &[6; 32], &set, scheme, k, &pk, c
                ));
                assert!(!verify_key_compact(
                    &root,
                    &wallet,
                    &set,
                    scheme,
                    k,
                    &EMPTY_LEAF,
                    c
                ));
                assert!(!verify_key_compact(
                    &root,
                    &wallet,
                    &set,
                    scheme,
                    k ^ 1,
                    &pk,
                    c
                ));
                assert!(!verify_key_compact(
                    &root,
                    &wallet,
                    &set,
                    SchemeId::MlDsa65,
                    k,
                    &pk,
                    c
                ));
                let other = if scheme == SchemeId::MlDsa44 {
                    SchemeId::FnDsaR3_512
                } else {
                    SchemeId::MlDsa44
                };
                assert!(!verify_key_compact(&root, &wallet, &set, other, k, &pk, c));
                if other_set != set {
                    assert!(!verify_key_compact(
                        &root, &wallet, &other_set, scheme, k, &pk, c
                    ));
                }
                // The full proof of another leaf, compressed for this one.
                if n > 1 {
                    let other_leaf = leaf
                        .checked_add(1)
                        .unwrap()
                        .checked_rem(usize::from(n))
                        .unwrap();
                    if let Some(o) = compress_proof(&set, leaf, &tree.proof(other_leaf)) {
                        assert!(!verify_key_compact(
                            &root,
                            &wallet,
                            &set,
                            scheme,
                            k,
                            &pk,
                            o.as_slice()
                        ));
                    }
                }

                // A full proof with a non-empty value where the key set
                // implies an empty subtree is not compressible.
                for level in 0..TREE_HEIGHT {
                    if is_empty_sibling_subtree(n as usize, leaf, level) {
                        let mut bad = full;
                        bad[level] = flip_byte(bad[level], 0);
                        assert_eq!(compress_proof(&set, leaf, &bad), None);
                    }
                }
            }
            // Empty leaves have no proof.
            assert_eq!(compact_proof_len(&set, n as usize), None);
            assert_eq!(compress_proof(&set, n as usize, &tree.proof(0)), None);
            assert_eq!(expand_compact_proof(&set, n as usize, &[]), None);
        }
        assert_eq!(pairs, 528);
    }
}
