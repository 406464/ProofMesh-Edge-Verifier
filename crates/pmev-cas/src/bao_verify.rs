//! BLAKE3 bao 校验，chunk group 为 16 KiB。
//!
//! `.obao` 与 `bao-tree` 的前序 outboard（`BlockSize::from_chunk_log(4)`）逐字节一致，
//! 根哈希就是整个对象的普通 BLAKE3。解析 `.obao` 时先验完全部内部节点，之后每组只需比较一次
//! 哈希。[`VerifiedGroup`] 与 [`VerifiedRange`] 只能由校验成功产生，落盘和解包接口只收这两种类型。

use std::io;
use std::ops::Range;

use blake3::hazmat::{
    merge_subtrees_non_root, merge_subtrees_root, ChainingValue, HasherExt, Mode,
};
use blake3::{Hash, Hasher};

pub const GROUP_LEN: usize = 16 * 1024;
const GROUP: u64 = GROUP_LEN as u64;
const NODE_LEN: usize = 64;
/// 单个对象上限，同时把 `.obao` 限制在 16 MiB 以内。
pub const MAX_OBJECT_LEN: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BaoError {
    #[error("object length {0} is zero or above the supported maximum")]
    ObjectLength(u64),
    #[error("outboard is {actual} bytes, expected {expected}")]
    OutboardLength { expected: u64, actual: u64 },
    #[error("outboard node does not match the root hash")]
    OutboardMismatch,
    #[error("chunk group at offset {offset} does not match the root hash")]
    GroupMismatch { offset: u64 },
    #[error("range is empty, unaligned or outside the object")]
    BadRange,
    #[error("stream ended at offset {verified}, expected {expected}")]
    Truncated { verified: u64, expected: u64 },
    #[error("stream continues past the requested range")]
    TrailingData,
    #[error("verifier already failed")]
    Poisoned,
    #[error("writing verified data failed: {0}")]
    Sink(#[source] io::Error),
}

/// 已经对根哈希验证过的哈希树，只保留每组的链值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outboard {
    root: Hash,
    len: u64,
    /// 只有一组时存的是根哈希本身。
    leaves: Vec<ChainingValue>,
}

fn group_count(len: u64) -> Result<u64, BaoError> {
    if len == 0 || len > MAX_OBJECT_LEN {
        return Err(BaoError::ObjectLength(len));
    }
    Ok(len.div_ceil(GROUP))
}

/// 严格小于 `count` 的最大二次幂，`count >= 2`。
fn left_groups(count: usize) -> usize {
    count.next_power_of_two() / 2
}

fn merge(node: &[u8; NODE_LEN], is_root: bool) -> ChainingValue {
    let (left, right) = split_node(node);
    if is_root {
        *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&left, &right, Mode::Hash)
    }
}

fn split_node(node: &[u8; NODE_LEN]) -> (ChainingValue, ChainingValue) {
    let mut left = [0; 32];
    let mut right = [0; 32];
    left.copy_from_slice(&node[..32]);
    right.copy_from_slice(&node[32..]);
    (left, right)
}

/// 按前序写出内部节点并返回子树哈希。
fn write_tree(leaves: &[ChainingValue], is_root: bool, out: &mut Vec<u8>) -> ChainingValue {
    if let [leaf] = leaves {
        return *leaf;
    }
    let at = out.len();
    out.extend_from_slice(&[0; NODE_LEN]);
    let (left, right) = leaves.split_at(left_groups(leaves.len()));
    let mut node = [0; NODE_LEN];
    node[..32].copy_from_slice(&write_tree(left, false, out));
    node[32..].copy_from_slice(&write_tree(right, false, out));
    out[at..at + NODE_LEN].copy_from_slice(&node);
    merge(&node, is_root)
}

/// 前序读取内部节点，逐个对照父节点给出的哈希。递归深度不超过 log2(组数)。
fn read_tree(
    nodes: &mut std::slice::Iter<'_, [u8; NODE_LEN]>,
    expected: ChainingValue,
    is_root: bool,
    count: usize,
    leaves: &mut Vec<ChainingValue>,
) -> Result<(), BaoError> {
    if count == 1 {
        leaves.push(expected);
        return Ok(());
    }
    let node = nodes.next().ok_or(BaoError::OutboardMismatch)?;
    if merge(node, is_root) != expected {
        return Err(BaoError::OutboardMismatch);
    }
    let (left, right) = split_node(node);
    let left_count = left_groups(count);
    read_tree(nodes, left, false, left_count, leaves)?;
    read_tree(nodes, right, false, count - left_count, leaves)
}

impl Outboard {
    /// 发布端：为完整数据建树。
    pub fn create(data: &[u8]) -> Result<Self, BaoError> {
        let len = data.len() as u64;
        let count = group_count(len)?;
        let leaves: Vec<ChainingValue> = if count == 1 {
            vec![*blake3::hash(data).as_bytes()]
        } else {
            data.chunks(GROUP_LEN)
                .zip(0u64..)
                .map(|(group, index)| group_cv(index, group))
                .collect()
        };
        let root = Hash::from_bytes(write_tree(&leaves, true, &mut Vec::new()));
        Ok(Self { root, len, leaves })
    }

    /// `.obao` 的确切长度，用来限制下载大小。
    pub fn encoded_len(object_len: u64) -> Result<u64, BaoError> {
        Ok((group_count(object_len)? - 1) * NODE_LEN as u64)
    }

    /// 解析不可信的 `.obao`。`root` 与 `len` 必须来自签名清单或中心派单。
    pub fn parse(root: Hash, len: u64, encoded: &[u8]) -> Result<Self, BaoError> {
        let expected = Self::encoded_len(len)?;
        let actual = encoded.len() as u64;
        if expected != actual {
            return Err(BaoError::OutboardLength { expected, actual });
        }
        let count = encoded.len() / NODE_LEN + 1;
        let mut leaves = Vec::with_capacity(count);
        let mut nodes = encoded.as_chunks().0.iter();
        read_tree(&mut nodes, *root.as_bytes(), true, count, &mut leaves)?;
        Ok(Self { root, len, leaves })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity((self.leaves.len() - 1) * NODE_LEN);
        write_tree(&self.leaves, true, &mut out);
        out
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn object_len(&self) -> u64 {
        self.len
    }

    /// 扩展到完整的组边界。空区间或越界返回错误。
    pub fn align(&self, range: Range<u64>) -> Result<Range<u64>, BaoError> {
        if range.start >= range.end || range.end > self.len {
            return Err(BaoError::BadRange);
        }
        let start = range.start / GROUP * GROUP;
        let end = (range.end.div_ceil(GROUP) * GROUP).min(self.len);
        Ok(start..end)
    }

    /// 校验从 `offset` 开始的一整组。
    pub fn verify_group<'a>(
        &self,
        offset: u64,
        data: &'a [u8],
    ) -> Result<VerifiedGroup<'a>, BaoError> {
        if !offset.is_multiple_of(GROUP) || offset >= self.len {
            return Err(BaoError::BadRange);
        }
        let index = offset / GROUP;
        let expected_len = (self.len - offset).min(GROUP);
        let leaf = usize::try_from(index)
            .ok()
            .and_then(|index| self.leaves.get(index))
            .ok_or(BaoError::BadRange)?;
        // 长度检查必须在 hazmat 调用之前：空输入或超长子树会使它 panic。
        let matches = data.len() as u64 == expected_len
            && if self.leaves.len() == 1 {
                blake3::hash(data) == self.root
            } else {
                group_cv(index, data) == *leaf
            };
        if !matches {
            return Err(BaoError::GroupMismatch { offset });
        }
        Ok(VerifiedGroup {
            root: self.root,
            offset,
            data,
        })
    }

    /// 校验一段已在内存中的数据，起止必须落在组边界上。
    pub fn verify_range(&self, offset: u64, data: Vec<u8>) -> Result<VerifiedRange, BaoError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(BaoError::BadRange)?;
        let mut verifier = StreamVerifier::new(self, offset..end)?;
        verifier.push(&data, &mut |_| Ok(()))?;
        verifier.finish()?;
        Ok(VerifiedRange {
            root: self.root,
            offset,
            data,
        })
    }
}

fn group_cv(index: u64, data: &[u8]) -> ChainingValue {
    Hasher::new()
        .set_input_offset(index * GROUP)
        .update(data)
        .finalize_non_root()
}

/// 一组已通过校验的字节。
#[derive(Clone, Copy, Debug)]
pub struct VerifiedGroup<'a> {
    root: Hash,
    offset: u64,
    data: &'a [u8],
}

impl<'a> VerifiedGroup<'a> {
    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}

/// 一段已通过校验的连续字节。
#[derive(Clone, Debug)]
pub struct VerifiedRange {
    root: Hash,
    offset: u64,
    data: Vec<u8>,
}

impl VerifiedRange {
    /// 从 `offset` 开始的空区间，之后只能用已校验的整组追加。
    pub fn empty(root: Hash, offset: u64) -> Self {
        Self {
            root,
            offset,
            data: Vec::new(),
        }
    }

    /// 追加紧接在末尾的一组；对象不同或不连续时拒绝。
    pub fn append(&mut self, group: &VerifiedGroup<'_>) -> Result<(), BaoError> {
        if group.root != self.root || group.offset != self.offset + self.data.len() as u64 {
            return Err(BaoError::BadRange);
        }
        self.data.extend_from_slice(group.data);
        Ok(())
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Drops already-consumed verified prefix bytes strictly before `keep_from` in whole
    /// `GROUP_LEN` (16 KiB) increments. Preserves group alignment for `groups()` and
    /// `append()` continuity while cutting streaming unpack peak RAM by >10x.
    pub fn drop_verified_before(&mut self, keep_from: u64) {
        if keep_from <= self.offset {
            return;
        }
        let delta = keep_from - self.offset;
        let aligned_drop = (delta / GROUP) * GROUP;
        let drop_len = usize::try_from(aligned_drop)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        if drop_len > 0 {
            self.data.drain(..drop_len);
            self.offset += drop_len as u64;
        }
    }

    /// 逐组遍历，不重算哈希。
    pub fn groups(&self) -> impl Iterator<Item = VerifiedGroup<'_>> {
        // 数据只能由整组追加而来，offset 必在组边界上，按 GROUP_LEN 切分即为各组。
        (0u64..)
            .zip(self.data.chunks(GROUP_LEN))
            .map(|(index, data)| VerifiedGroup {
                root: self.root,
                offset: self.offset + index * GROUP,
                data,
            })
    }

    /// 按对象内的绝对偏移取子区间，未覆盖时返回 `None`。
    pub fn slice(&self, range: Range<u64>) -> Option<&[u8]> {
        let start = usize::try_from(range.start.checked_sub(self.offset)?).ok()?;
        let end = usize::try_from(range.end.checked_sub(self.offset)?).ok()?;
        self.data.get(start..end)
    }
}

/// 流式校验器：输入可以任意切分，`sink` 只会按顺序收到通过校验的整组。
pub struct StreamVerifier<'a> {
    outboard: &'a Outboard,
    position: u64,
    end: u64,
    pending: Vec<u8>,
    failed: bool,
}

impl<'a> StreamVerifier<'a> {
    pub fn new(outboard: &'a Outboard, range: Range<u64>) -> Result<Self, BaoError> {
        if outboard.align(range.clone())? != range {
            return Err(BaoError::BadRange);
        }
        Ok(Self {
            outboard,
            position: range.start,
            end: range.end,
            pending: Vec::new(),
            failed: false,
        })
    }

    /// 已验证并交给 `sink` 的末尾，断线后从这里续传。
    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn push(
        &mut self,
        input: &[u8],
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), BaoError> {
        if self.failed {
            return Err(BaoError::Poisoned);
        }
        let result = self.push_inner(input, sink);
        self.failed = result.is_err();
        result
    }

    fn push_inner(
        &mut self,
        mut input: &[u8],
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), BaoError> {
        while !input.is_empty() {
            // 不超过 GROUP_LEN，转换不会截断。
            let want = (self.end - self.position).min(GROUP) as usize;
            if want == 0 {
                return Err(BaoError::TrailingData);
            }
            let take = (want - self.pending.len()).min(input.len());
            let (head, rest) = input.split_at(take);
            input = rest;
            let group = if self.pending.is_empty() && take == want {
                head
            } else {
                self.pending.extend_from_slice(head);
                if self.pending.len() < want {
                    return Ok(());
                }
                &self.pending
            };
            sink(self.outboard.verify_group(self.position, group)?).map_err(BaoError::Sink)?;
            self.position += want as u64;
            self.pending.clear();
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(), BaoError> {
        if self.failed {
            return Err(BaoError::Poisoned);
        }
        if self.position != self.end {
            return Err(BaoError::Truncated {
                verified: self.position,
                expected: self.end,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bao_tree::io::outboard::PreOrderMemOutboard;
    use bao_tree::BlockSize;

    fn sample(len: usize) -> Vec<u8> {
        let mut data = vec![0; len];
        Hasher::new()
            .update(b"bao sample")
            .finalize_xof()
            .fill(&mut data);
        data
    }

    fn collect(
        outboard: &Outboard,
        range: Range<u64>,
        input: &[u8],
        step: usize,
    ) -> (Vec<u8>, Result<(), BaoError>) {
        let mut out = Vec::new();
        let mut verifier = StreamVerifier::new(outboard, range).unwrap();
        for piece in input.chunks(step) {
            let result = verifier.push(piece, &mut |group| {
                out.extend_from_slice(group.data());
                Ok(())
            });
            if result.is_err() {
                assert!(matches!(
                    verifier.push(b"x", &mut |_| panic!("poisoned verifier delivered data")),
                    Err(BaoError::Poisoned)
                ));
                return (out, result);
            }
        }
        let result = verifier.finish();
        (out, result)
    }

    const LENGTHS: [usize; 13] = [
        1,
        1023,
        1025,
        GROUP_LEN - 1,
        GROUP_LEN,
        GROUP_LEN + 1,
        2 * GROUP_LEN,
        2 * GROUP_LEN + 1,
        3 * GROUP_LEN,
        5 * GROUP_LEN + 77,
        8 * GROUP_LEN,
        17 * GROUP_LEN - 1,
        33 * GROUP_LEN + 1024,
    ];

    #[test]
    fn matches_bao_tree_and_plain_blake3() {
        for len in LENGTHS {
            let data = sample(len);
            let ours = Outboard::create(&data).unwrap();
            let theirs = PreOrderMemOutboard::create(&data, BlockSize::from_chunk_log(4));
            assert_eq!(ours.root(), blake3::hash(&data), "root for {len}");
            assert_eq!(ours.root(), theirs.root, "bao-tree root for {len}");
            assert_eq!(ours.encode(), theirs.data, "outboard for {len}");
            assert_eq!(
                Outboard::encoded_len(len as u64).unwrap(),
                theirs.data.len() as u64
            );
            let parsed = Outboard::parse(ours.root(), len as u64, &ours.encode()).unwrap();
            assert_eq!(parsed, ours);
            for step in [1000, GROUP_LEN, 3 * GROUP_LEN + 5] {
                let (out, result) = collect(&parsed, 0..len as u64, &data, step);
                result.unwrap();
                assert_eq!(out, data);
            }
        }
    }

    #[test]
    fn single_byte_tamper_is_caught_in_its_own_group() {
        let data = sample(5 * GROUP_LEN + 77);
        let outboard = Outboard::create(&data).unwrap();
        for position in [
            0,
            GROUP_LEN - 1,
            GROUP_LEN,
            3 * GROUP_LEN + 9000,
            5 * GROUP_LEN,
            data.len() - 1,
        ] {
            for bit in [0x01, 0x80] {
                let mut bad = data.clone();
                bad[position] ^= bit;
                let start = position / GROUP_LEN * GROUP_LEN;
                for step in [777, GROUP_LEN, bad.len()] {
                    let (out, result) = collect(&outboard, 0..data.len() as u64, &bad, step);
                    assert!(matches!(
                        result,
                        Err(BaoError::GroupMismatch { offset }) if offset == start as u64
                    ));
                    // 坏组之前的数据照常交付，坏组本身一个字节也不能出来。
                    assert_eq!(out, data[..start]);
                }
            }
        }
    }

    #[test]
    fn groups_cannot_be_swapped() {
        // 内容相同的组在不同位置有不同链值；内容不同的组更不能互换。
        let data = sample(4 * GROUP_LEN);
        let outboard = Outboard::create(&data).unwrap();
        let second = &data[GROUP_LEN..2 * GROUP_LEN];
        assert!(outboard.verify_group(GROUP, second).is_ok());
        assert!(outboard.verify_group(0, second).is_err());
        assert!(outboard.verify_group(2 * GROUP, second).is_err());
    }

    #[test]
    fn every_outboard_byte_is_authenticated() {
        let data = sample(5 * GROUP_LEN + 1);
        let outboard = Outboard::create(&data).unwrap();
        let encoded = outboard.encode();
        for position in 0..encoded.len() {
            let mut bad = encoded.clone();
            bad[position] ^= 1;
            assert!(matches!(
                Outboard::parse(outboard.root(), data.len() as u64, &bad),
                Err(BaoError::OutboardMismatch)
            ));
        }
    }

    #[test]
    fn hostile_lengths_are_rejected_before_allocation() {
        let root = blake3::hash(b"");
        for len in [0, MAX_OBJECT_LEN + 1, u64::MAX] {
            assert!(matches!(
                Outboard::parse(root, len, &[]),
                Err(BaoError::ObjectLength(_))
            ));
        }
        assert!(matches!(
            Outboard::parse(root, MAX_OBJECT_LEN, &[0; 64]),
            Err(BaoError::OutboardLength { .. })
        ));
        assert!(matches!(
            Outboard::create(&[]),
            Err(BaoError::ObjectLength(0))
        ));
    }

    #[test]
    fn wrong_object_length_with_same_group_count_fails_on_data() {
        let data = sample(GROUP_LEN + 100);
        let encoded = Outboard::create(&data).unwrap().encode();
        let lying = Outboard::parse(blake3::hash(&data), data.len() as u64 - 1, &encoded).unwrap();
        let (out, result) = collect(
            &lying,
            0..data.len() as u64 - 1,
            &data[..data.len() - 1],
            999,
        );
        assert!(matches!(result, Err(BaoError::GroupMismatch { .. })));
        assert_eq!(out.len(), GROUP_LEN);
    }

    #[test]
    fn ranges_truncation_and_trailing_data() {
        let data = sample(6 * GROUP_LEN + 10);
        let len = data.len() as u64;
        let outboard = Outboard::create(&data).unwrap();
        assert_eq!(outboard.align(1..2).unwrap(), 0..GROUP);
        assert_eq!(outboard.align(GROUP..GROUP + 1).unwrap(), GROUP..2 * GROUP);
        assert_eq!(outboard.align(len - 1..len).unwrap(), 6 * GROUP..len);
        assert!(outboard.align(3..3).is_err());
        assert!(outboard.align(0..len + 1).is_err());
        assert!(outboard.align(u64::MAX - 1..u64::MAX).is_err());
        assert!(StreamVerifier::new(&outboard, 1..GROUP).is_err());
        assert!(StreamVerifier::new(&outboard, 0..GROUP - 1).is_err());

        let middle = &data[2 * GROUP_LEN..4 * GROUP_LEN];
        let (out, result) = collect(&outboard, 2 * GROUP..4 * GROUP, middle, 5000);
        result.unwrap();
        assert_eq!(out, middle);

        let (out, result) = collect(&outboard, 0..len, &data[..GROUP_LEN + 5], 4096);
        assert!(matches!(
            result,
            Err(BaoError::Truncated { verified: GROUP, expected }) if expected == len
        ));
        assert_eq!(out, data[..GROUP_LEN]);

        let (out, result) = collect(&outboard, 0..GROUP, &data[..GROUP_LEN + 1], usize::MAX);
        assert!(matches!(result, Err(BaoError::TrailingData)));
        assert_eq!(out, data[..GROUP_LEN]);

        let range = outboard.verify_range(2 * GROUP, middle.to_vec()).unwrap();
        assert_eq!(
            range.slice(2 * GROUP + 5..2 * GROUP + 9),
            Some(&middle[5..9])
        );
        assert_eq!(range.slice(0..5), None);
        assert_eq!(range.slice(3 * GROUP..5 * GROUP), None);
        assert!(outboard.verify_range(u64::MAX, vec![0]).is_err());
    }

    #[test]
    fn sink_failure_stops_the_stream() {
        let data = sample(3 * GROUP_LEN);
        let outboard = Outboard::create(&data).unwrap();
        let mut verifier = StreamVerifier::new(&outboard, 0..data.len() as u64).unwrap();
        let mut calls = 0;
        let result = verifier.push(&data, &mut |_| {
            calls += 1;
            Err(io::Error::other("disk full"))
        });
        assert!(matches!(result, Err(BaoError::Sink(_))));
        assert_eq!(calls, 1);
        assert_eq!(verifier.position(), 0);
        assert!(matches!(verifier.finish(), Err(BaoError::Poisoned)));
    }
}
