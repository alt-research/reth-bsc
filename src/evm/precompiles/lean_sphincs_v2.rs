// SPDX-License-Identifier: MIT
// Verification port of ethereum/lean-sphincs at 164608fbb6652e77625b1d024ab85a8c738d808e.
// Reference copyright (c) 2026. See LEAN-SPHINCS-LICENSE-MIT.
use super::keccak256;

const N: usize = 18;
const HEIGHTS: [u32; 3] = [5, 5, 18];
const FORS_TREES: usize = 16;
const FORS_HEIGHT: usize = 10;
const CHAINS: usize = 36;
const OPENING: usize = (FORS_HEIGHT + 1) * N;
const WOTS_SIGNATURE: usize = 4 + CHAINS * N;
const FRAME: &[u8] = b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";
type Node = [u8; N];

pub(super) fn verify_wire(input: &[u8]) -> bool {
    if input.len() != 36 + 36 + 5_646 {
        return false;
    }
    let (pk, body) = input.split_at(36);
    let (msg, sig) = body.split_at(36);
    let (seed, root) = pk.split_at(N);
    let mut digest_input = [0; N + 36 + 42 + 36];
    digest_input[..N].copy_from_slice(&sig[..N]);
    digest_input[N..N + 36].copy_from_slice(pk);
    digest_input[N + 36..N + 78].copy_from_slice(FRAME);
    digest_input[N + 78..].copy_from_slice(msg);
    let digest = keccak256(digest_input);
    let index = ((u32::from_be_bytes([0, digest[20], digest[21], digest[22]]) & 0x7f_ffff) << 5)
        | u32::from(digest[23] & 31);
    let mut hasher = HashInput::new(seed);
    let mut roots = [0; FORS_TREES * N];
    let bottom_tree = u64::from(index >> HEIGHTS[0]);
    let bottom_leaf = index & 31;
    for (c, opening) in sig[N..N + FORS_TREES * OPENING].chunks_exact(OPENING).enumerate() {
        let bit = c * FORS_HEIGHT;
        let start = bit / 8;
        let word = u16::from_be_bytes([digest[start], digest[start + 1]]);
        let secret_index = u32::from((word >> (6 - bit % 8)) & 1023);
        let address = |z, i| [bottom_leaf, z, ((c as u32) << (FORS_HEIGHT as u32 - z)) + i];
        let leaf = hasher.hash(0, bottom_tree, 3, address(0, secret_index), &opening[..N]);
        let node = climb(leaf, secret_index, &opening[N..], |z, i, pair| {
            hasher.hash(0, bottom_tree, 3, address(z, i), pair)
        });
        roots[c * N..(c + 1) * N].copy_from_slice(&node);
    }
    let mut node = hasher.hash(0, bottom_tree, 4, [bottom_leaf, 0, 0], &roots);
    let mut level_index = index;
    let mut rest = &sig[N + FORS_TREES * OPENING..];
    for (layer, height) in HEIGHTS.into_iter().enumerate() {
        let tree = u64::from(level_index >> height);
        let leaf = level_index & ((1 << height) - 1);
        let (wots, trailing) = rest.split_at(WOTS_SIGNATURE);
        let (path, trailing) = trailing.split_at(height as usize * N);
        let Some(wots_leaf) = hasher.wots_leaf(layer as u8, tree, leaf, node, wots) else {
            return false;
        };
        node = climb(wots_leaf, leaf, path, |z, i, pair| {
            hasher.hash(layer as u8, tree, 2, [0, z, i], pair)
        });
        level_index >>= height;
        rest = trailing;
    }
    node == root
}

struct HashInput([u8; N + 22 + CHAINS * N]);

impl HashInput {
    fn new(seed: &[u8]) -> Self {
        let mut bytes = [0; N + 22 + CHAINS * N];
        bytes[..N].copy_from_slice(seed);
        Self(bytes)
    }

    fn hash(&mut self, layer: u8, tree: u64, kind: u8, words: [u32; 3], msg: &[u8]) -> Node {
        let bytes = &mut self.0;
        bytes[N] = layer;
        bytes[N + 1..N + 9].copy_from_slice(&tree.to_be_bytes());
        bytes[N + 9] = kind;
        for (field, word) in bytes[N + 10..N + 22].chunks_exact_mut(4).zip(words) {
            field.copy_from_slice(&word.to_be_bytes());
        }
        let end = N + 22 + msg.len();
        bytes[N + 22..end].copy_from_slice(msg);
        let mut result = [0; N];
        result.copy_from_slice(&keccak256(&bytes[..end])[..N]);
        result
    }

    fn wots_leaf(
        &mut self,
        layer: u8,
        tree: u64,
        leaf: u32,
        msg: Node,
        sig: &[u8],
    ) -> Option<Node> {
        let mut encoding = [0; N + 4];
        encoding[..N].copy_from_slice(&msg);
        encoding[N..].copy_from_slice(&sig[..4]);
        let digits = self.hash(layer, tree, 7, [leaf, 0, 0], &encoding);
        let digits = digits.into_iter().flat_map(|x| [x >> 4, x & 15]);
        if digits.clone().map(u16::from).sum::<u16>() != 340 {
            return None;
        }
        let mut ends = [0; CHAINS * N];
        let entries = sig[4..].chunks_exact(N).zip(digits).zip(ends.chunks_exact_mut(N));
        for (i, ((start, digit), end)) in entries.enumerate() {
            let mut cursor = [0; N];
            cursor.copy_from_slice(start);
            for step in digit..15 {
                cursor = self.hash(layer, tree, 0, [leaf, i as u32, u32::from(step)], &cursor);
            }
            end.copy_from_slice(&cursor);
        }
        Some(self.hash(layer, tree, 1, [leaf, 0, 0], &ends))
    }
}

fn climb(
    mut leaf: Node,
    mut index: u32,
    path: &[u8],
    mut parent: impl FnMut(u32, u32, &[u8]) -> Node,
) -> Node {
    for (level, sibling) in path.chunks_exact(N).enumerate() {
        let mut pair = [0; 2 * N];
        let (left, right) = pair.split_at_mut(N);
        if index & 1 == 0 {
            left.copy_from_slice(&leaf);
            right.copy_from_slice(sibling);
        } else {
            left.copy_from_slice(sibling);
            right.copy_from_slice(&leaf);
        }
        index >>= 1;
        leaf = parent(level as u32 + 1, index, &pair);
    }
    leaf
}

#[cfg(test)]
mod tests {
    use super::verify_wire;

    #[test]
    fn altlayer_lean_sphincs_v2_matches_geth_python_vectors() {
        let vectors = include_bytes!("../../../tests/fixtures/lean_sphincs_v2.bin");
        assert_eq!(vectors.len() % 5719, 0);
        assert!(vectors.len() > 5719);
        for (i, vector) in vectors.chunks_exact(5719).enumerate() {
            assert_eq!(verify_wire(&vector[1..]), vector[0] == 1, "vector {i}");
        }
        assert!(!verify_wire(&[]));
        assert!(!verify_wire(&vectors[1..5718]));
    }
}
