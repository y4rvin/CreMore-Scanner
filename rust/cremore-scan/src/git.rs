//! 받아 둔 git pack(저장소 이력 전체)을 읽기만 한다. 네트워크를 쓰지 않고 작업 폴더를 만들지 않는다.
//!
//! - `index_pack`: pack을 검증하고(끝 체크섬, 모든 객체의 해시, 한도) 그 옆에 인덱스를 쓴다
//! - `Walk`: 브랜치 head들에서 커밋을 걸으며 (커밋, 경로, blob) 줄을 낸다. GitHub REST로 이력을 걸을 때와 같은
//!   브랜치 집합·같은 순서다
//!   1. 첫 head가 기본 브랜치면: 그 head에서 조상으로, 커밋 시각이 늦은 것부터(같으면 먼저 만난 것부터)
//!   2. 다른 브랜치는 기본 브랜치에서 닿지 않는 커밋만. 기본 브랜치와 공통 조상이 있으면 오래된 것부터(비교 API 순서),
//!      없으면 1과 같은 순서. 첫 head가 기본 브랜치가 아니면 모든 브랜치가 1과 같다
//!   3. 커밋의 줄은 첫 부모와의 트리 차이(머지 커밋도 첫 부모, 뿌리 커밋은 모든 항목)에서 지운 것을 뺀 것, 경로 순서.
//!      같은 (경로, blob)은 처음 본 줄 하나만
//! - `Pack::read_blob`: blob 하나를 푼다. 크기가 한도를 넘으면 풀지 않는다
//! - `Pack::entry_at`: 커밋 하나의 트리에서 경로 하나의 객체 ID(다른 브랜치 head에 그 blob이 그대로 있는지 볼 때)
//!
//! pack은 남의 데이터다. 객체 수·객체 크기·delta 사슬 깊이·압축 해제 비율·트리 깊이에 상한을 둔다(`Limits`).
//! 같은 하위 트리를 여러 이름으로 가리키는 작은 pack은 걷기에서 경로가 거듭제곱으로 늘어난다(트리 폭탄): 커밋 하나에서
//! 견주는 트리 항목 수와 걷기 전체가 쥐는 바이트(낸 (경로, blob) 기억과 아직 내지 않은 줄)에도 상한을 둔다.
//! 오류는 고정 코드(`GitError`)뿐이고 경로·값·위치를 담지 않는다.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use gix_hash::{ObjectId, oid};
use gix_object::Kind;
use gix_object::commit::ref_iter::Token;
use gix_pack::cache::DecodeEntry;
use gix_pack::data::decode::{entry, header};
use gix_pack::{data, index};
use gix_zlib::Inflate;
use zeroize::Zeroizing;

const HASH: gix_hash::Kind = gix_hash::Kind::Sha1;
const TREE: u32 = 0o040000;
const GITLINK: u32 = 0o160000;

/// 고정 오류 코드
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitError {
    /// pack·인덱스가 망가졌거나 서로 맞지 않음, 걸을 커밋·트리가 pack에 없음
    Invalid,
    /// 한도(`Limits`)를 넘음
    Limit,
    /// 파일을 열거나 쓰지 못함
    Io,
}

impl GitError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "GIT_PACK_INVALID",
            Self::Limit => "GIT_PACK_LIMIT",
            Self::Io => "GIT_PACK_IO",
        }
    }
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for GitError {}

fn classify(error: gix_error::Error) -> GitError {
    if error.is_resource_exhausted() {
        GitError::Limit
    } else {
        GitError::Invalid
    }
}

/// 남의 pack을 읽을 때의 상한. 한계: 기본값은 작업자 메모리(실행기 하나 약 0.9GiB) 안에서 고른 어림값이다
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// pack 하나의 객체 수(인덱스를 만드는 동안 객체마다 수십 바이트를 든다)
    pub max_objects: u32,
    /// 한 번에 잡는 버퍼 하나: 풀어 놓은 객체 하나(delta 결과 포함)
    pub max_object_bytes: usize,
    /// delta 사슬 깊이(git이 만드는 pack의 최대 깊이)
    pub max_delta_depth: u32,
    /// 모든 항목을 zlib로 푼 바이트 ÷ pack 파일 크기
    pub max_inflate_ratio: u64,
    /// 트리 안 폴더 깊이(git 기본 2048보다 낮게: 재귀가 작은 스레드 스택에도 든다)
    pub max_tree_depth: usize,
    /// 걷기에서 커밋 하나가 견주는 트리 항목 수(앞뒤 트리 합). 파일 100만 개짜리 첫 커밋도 넉넉히 든다
    pub max_commit_entries: u64,
    /// 걷기 전체가 쥐는 바이트 어림: 낸 (경로, blob) 기억·걸은 커밋 표·아직 내지 않은 줄
    pub max_walk_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_objects: 8_000_000,
            max_object_bytes: 512 << 20,
            max_delta_depth: 4095,
            max_inflate_ratio: 100,
            max_tree_depth: 1024,
            max_commit_entries: 10_000_000,
            max_walk_bytes: 512 << 20,
        }
    }
}

/// 쓰기 오류가 났는지 기억하는 출력(인덱스를 쓰다 디스크가 차면 pack 탓이 아니라 `Io`)
struct Recorded<W> {
    inner: W,
    failed: bool,
}

impl<W: Write> Write for Recorded<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(buf);
        self.failed |= result.is_err();
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.inner.flush();
        self.failed |= result.is_err();
        result
    }
}

fn entry_bytes(range: data::EntryRange, pack: &data::File) -> Option<&[u8]> {
    pack.entry_slice(range)
}

/// pack 파일을 검증하고 인덱스를 `index`에 쓴다(같은 폴더의 임시 파일에 다 쓴 뒤 이름을 바꾼다). 객체 수를 돌려준다
pub fn index_pack(pack: &Path, index: &Path, limits: &Limits) -> Result<u32, GitError> {
    let pack_bytes = fs::metadata(pack).map_err(|_| GitError::Io)?.len();
    let reader = BufReader::with_capacity(1 << 16, File::open(pack).map_err(|_| GitError::Io)?);
    let entries = data::input::BytesToEntriesIter::new_from_header(
        reader,
        data::input::Mode::Verify,
        data::input::EntryDataMode::Crc32,
        HASH,
    )
    .map_err(classify)?;
    if entries.len() > limits.max_objects as usize {
        return Err(GitError::Limit);
    }
    let version = entries.version();
    let budget = pack_bytes.saturating_mul(limits.max_inflate_ratio);
    let mut inflated = 0u64;
    let mut entries = entries.map(|item| {
        let item = item?;
        inflated = inflated.saturating_add(item.decompressed_size);
        if inflated > budget {
            return Err(gix_error::message("inflate ratio").allocation_limit_error());
        }
        Ok(item)
    });
    let mut part = OsString::from(index.as_os_str());
    part.push(".tmp");
    let part = PathBuf::from(part);
    let mut out = Recorded {
        inner: BufWriter::new(File::create(&part).map_err(|_| GitError::Io)?),
        failed: false,
    };
    let written = index::write_data_iter_to_stream(
        index::Version::V2,
        || {
            let file = data::File::at(pack, HASH).map_err(io::Error::other)?;
            Ok((entry_bytes, file))
        },
        &mut entries,
        Some(1),
        &mut gix_utils::progress::Discard,
        &mut out,
        &AtomicBool::new(false),
        HASH,
        Some(limits.max_object_bytes),
        version,
    );
    let result = match written {
        Ok(outcome) => out
            .flush()
            .and_then(|()| out.inner.get_ref().sync_all())
            .map_err(|_| GitError::Io)
            .map(|()| outcome.num_objects),
        Err(_) if out.failed => Err(GitError::Io),
        Err(error) => Err(classify(error)),
    };
    drop(out);
    match result {
        Ok(count) => fs::rename(&part, index)
            .map(|()| count)
            .map_err(|_| GitError::Io),
        Err(error) => {
            let _ = fs::remove_file(&part);
            Err(error)
        }
    }
}

/// 걷기 줄 하나. `size`는 blob이 pack에 없으면(서브모듈 커밋·받지 않은 큰 blob) None
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub commit: ObjectId,
    pub path: Vec<u8>,
    pub blob: ObjectId,
    pub size: Option<u64>,
    pub mode: u32,
}

struct Commit {
    tree: ObjectId,
    parents: Vec<ObjectId>,
    time: i64,
}

struct TreeEntry {
    name: Vec<u8>,
    mode: u32,
    oid: ObjectId,
}

/// git이 견줄 때 쓰는 모드(일반 파일은 실행 비트만 본다, 알 수 없는 종류는 서브모듈)
fn canonical(mode: gix_object::tree::EntryMode) -> u32 {
    let value = u32::from(mode.value());
    match value & 0o170000 {
        0o100000 if value & 0o111 != 0 => 0o100755,
        0o100000 => 0o100644,
        0o120000 => 0o120000,
        TREE => TREE,
        _ => GITLINK,
    }
}

fn order(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    gix_object::tree::name_order(&a.name, a.mode == TREE, &b.name, b.mode == TREE)
}

/// 인덱스와 함께 연 pack(읽기 전용, 여러 스레드가 함께 쓴다)
pub struct Pack {
    data: data::File,
    index: index::File,
    limits: Limits,
}

impl Pack {
    pub fn open(pack: &Path, index_path: &Path, limits: Limits) -> Result<Self, GitError> {
        if !pack.is_file() || !index_path.is_file() {
            return Err(GitError::Io);
        }
        let data = data::File::at(pack, HASH)
            .map_err(classify)?
            .with_alloc_limit_bytes(Some(limits.max_object_bytes));
        let index = index::File::at(index_path, HASH).map_err(classify)?;
        if index.pack_checksum() != data.checksum() || index.num_objects() != data.num_objects() {
            return Err(GitError::Invalid);
        }
        Ok(Self {
            data,
            index,
            limits,
        })
    }

    fn entry(&self, id: &oid) -> Result<Option<data::Entry>, GitError> {
        let Some(at) = self.index.lookup(id) else {
            return Ok(None);
        };
        self.data
            .entry(self.index.pack_offset_at_index(at))
            .map(Some)
            .map_err(classify)
    }

    /// 객체의 종류·크기(delta 사슬을 머리만 따라간다)
    fn header(
        &self,
        item: data::Entry,
        inflate: &mut Inflate,
    ) -> Result<header::Outcome, GitError> {
        let base = |id: &oid| -> gix_error::Result<Option<header::ResolvedBase>> {
            match self.index.lookup(id) {
                None => Ok(None),
                Some(at) => Ok(Some(header::ResolvedBase::InPack(
                    self.data.entry(self.index.pack_offset_at_index(at))?,
                ))),
            }
        };
        let outcome = self
            .data
            .decode_header(item, inflate, &base)
            .map_err(classify)?;
        if outcome.num_deltas > self.limits.max_delta_depth {
            return Err(GitError::Limit);
        }
        Ok(outcome)
    }

    /// `kind` 객체의 바이트. pack에 없거나 다른 종류면 None, 크기가 `max_bytes`를 넘으면 풀지 않고 None
    fn object(
        &self,
        id: &oid,
        kind: Kind,
        max_bytes: u64,
        inflate: &mut Inflate,
        cache: &mut dyn DecodeEntry,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, GitError> {
        let Some(item) = self.entry(id)? else {
            return Ok(None);
        };
        let head = self.header(item.clone(), inflate)?;
        let limit = max_bytes.min(self.limits.max_object_bytes as u64);
        if head.kind != kind || head.object_size > limit {
            return Ok(None);
        }
        let base = |id: &oid, _: &mut Vec<u8>| -> gix_error::Result<Option<entry::ResolvedBase>> {
            match self.index.lookup(id) {
                None => Ok(None),
                Some(at) => Ok(Some(entry::ResolvedBase::InPack(
                    self.data.entry(self.index.pack_offset_at_index(at))?,
                ))),
            }
        };
        let mut out = Zeroizing::new(Vec::new());
        self.data
            .decode_entry(item, &mut out, inflate, &base, cache)
            .map_err(classify)?;
        Ok(Some(out))
    }

    /// blob 하나의 바이트. pack에 없거나 blob이 아니거나 크기가 `max_bytes`를 넘으면(풀지 않는다) None
    pub fn read_blob(
        &self,
        id: &oid,
        max_bytes: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, GitError> {
        // blob 내용은 캐시에 남기지 않는다
        self.object(
            id,
            Kind::Blob,
            max_bytes,
            &mut Inflate::default(),
            &mut gix_pack::cache::Never,
        )
    }

    /// `commit`의 트리에서 `path`('/'로 나눈 경로)의 객체 ID. 없거나 폴더면 None. 커밋이 pack에 없으면 `Invalid`
    pub fn entry_at(&self, commit: &oid, path: &[u8]) -> Result<Option<ObjectId>, GitError> {
        let names: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
        if names.len() > self.limits.max_tree_depth {
            return Err(GitError::Limit);
        }
        let mut work = Work::default();
        let mut tree = self.commit(commit, &mut work)?.tree;
        for (at, name) in names.iter().enumerate() {
            let Some(item) = self
                .tree(&tree, &mut work)?
                .into_iter()
                .find(|item| item.name == *name)
            else {
                return Ok(None);
            };
            match (at + 1 == names.len(), item.mode == TREE) {
                (true, false) => return Ok(Some(item.oid)),
                (false, true) => tree = item.oid,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn blob_size(&self, id: &oid, work: &mut Work) -> Result<Option<u64>, GitError> {
        let Some(item) = self.entry(id)? else {
            return Ok(None);
        };
        let head = self.header(item, &mut work.inflate)?;
        Ok((head.kind == Kind::Blob).then_some(head.object_size))
    }

    fn commit(&self, id: &oid, work: &mut Work) -> Result<Commit, GitError> {
        let raw = self
            .object(
                id,
                Kind::Commit,
                u64::MAX,
                &mut work.inflate,
                &mut work.bases,
            )?
            .ok_or(GitError::Invalid)?;
        let (mut tree, mut parents, mut time) = (None, Vec::new(), 0);
        for token in gix_object::CommitRefIter::from_bytes(&raw, HASH) {
            match token.map_err(|_| GitError::Invalid)? {
                Token::Tree { id } => tree = Some(id),
                Token::Parent { id } => parents.push(id),
                Token::Committer { signature } => {
                    time = signature.seconds();
                    break;
                }
                _ => {}
            }
        }
        Ok(Commit {
            tree: tree.ok_or(GitError::Invalid)?,
            parents,
            time,
        })
    }

    fn tree(&self, id: &oid, work: &mut Work) -> Result<Vec<TreeEntry>, GitError> {
        let raw = self
            .object(id, Kind::Tree, u64::MAX, &mut work.inflate, &mut work.bases)?
            .ok_or(GitError::Invalid)?;
        gix_object::TreeRefIter::from_bytes(&raw, HASH)
            .map(|item| {
                let item = item.map_err(|_| GitError::Invalid)?;
                Ok(TreeEntry {
                    name: item.filename.to_vec(),
                    mode: canonical(item.mode),
                    oid: item.oid.to_owned(),
                })
            })
            .collect()
    }
}

const BASES_BYTES: usize = 64 << 20;

/// 걷기가 거듭 푸는 트리·커밋의 delta 결과(pack 위치로 찾는다). 다음 판의 사슬이 여기서 멈춰 앞부분을 다시 풀지
/// 않는다. 한계: 상한(`BASES_BYTES`)을 넘으면 통째로 비운다(걷기는 이웃한 판을 잇달아 풀어 대개 바로 다시 찬다)
#[derive(Default)]
struct Bases {
    objects: HashMap<u64, (Kind, Vec<u8>, usize)>,
    bytes: usize,
}

impl DecodeEntry for Bases {
    fn put(&mut self, _pack: u32, offset: u64, data: &[u8], kind: Kind, compressed: usize) {
        if data.len() > BASES_BYTES / 8 {
            return;
        }
        if self.bytes + data.len() > BASES_BYTES {
            self.objects.clear();
            self.bytes = 0;
        }
        self.bytes += data.len();
        if let Some(old) = self
            .objects
            .insert(offset, (kind, data.to_vec(), compressed))
        {
            self.bytes -= old.1.len();
        }
    }

    fn get(&mut self, _pack: u32, offset: u64, out: &mut Vec<u8>) -> Option<(Kind, usize)> {
        let (kind, data, compressed) = self.objects.get(&offset)?;
        out.clear();
        out.extend_from_slice(data);
        Some((*kind, *compressed))
    }
}

/// 걷기 하나의 풀기 상태(압축 해제기, 트리·커밋 캐시)
#[derive(Default)]
struct Work {
    inflate: Inflate,
    bases: Bases,
}

// 걷기 바이트 어림의 항목 하나 몫(경로 바이트 밖): (경로, blob) 기억 한 칸, 걸은 커밋 한 칸, 내지 않은 줄 하나
// (해시 표 칸·Vec 머리·할당 여유를 넣은 어림값 — 재지 않았다)
const SEEN_BYTES: usize = 96;
const COMMIT_BYTES: usize = 64;
const ROW_BYTES: usize = 96;
// DAG 탐색은 줄을 내기 전에 queue·queued·parents·out을 함께 가진다. 각 커밋의 네 자료구조와
// 해시 표의 여유 공간까지 어림해, 객체를 읽거나 새 칸을 할당하기 전에 기존 걷기 예산으로 제한한다.
const DAG_COMMIT_BYTES: usize = 256;

/// 걷기(반복자). 줄은 커밋 하나씩 만들어 낸다
pub struct Walk {
    pack: Arc<Pack>,
    heads: Vec<ObjectId>,
    first_is_default: bool,
    next_head: usize,
    in_default: bool,
    order: VecDeque<ObjectId>,
    // 줄을 낸 커밋 → 기본 브랜치 head에서 닿는지
    walked: HashMap<ObjectId, bool>,
    seen: HashSet<(Vec<u8>, ObjectId)>,
    rows: VecDeque<Row>,
    work: Work,
    done: bool,
    // 지금 커밋에서 견준 트리 항목 수, 걷기 전체가 쥔 바이트 어림(`Limits::max_commit_entries`·`max_walk_bytes`)
    entries: u64,
    bytes: usize,
}

impl Walk {
    /// `heads`는 걸을 순서(기본 브랜치가 있으면 맨 앞). `first_is_default`: 맨 앞 head가 기본 브랜치인지
    pub fn new(pack: Arc<Pack>, heads: Vec<ObjectId>, first_is_default: bool) -> Self {
        Self {
            pack,
            heads,
            first_is_default,
            next_head: 0,
            in_default: false,
            order: VecDeque::new(),
            walked: HashMap::new(),
            seen: HashSet::new(),
            rows: VecDeque::new(),
            work: Work::default(),
            done: false,
            entries: 0,
            bytes: 0,
        }
    }

    /// 마지막으로 낸 줄이 나온 head의 `heads` 안 번호(줄은 head 차례대로 나온다 — 한 head의 줄을 다 낸 뒤 다음 head를 걷는다)
    pub fn head(&self) -> usize {
        self.next_head.saturating_sub(1)
    }

    /// 걷기 전체가 쥐는 바이트 어림에 더하고 상한을 넘으면 `Limit`
    fn hold(&mut self, bytes: usize) -> Result<(), GitError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > self.pack.limits.max_walk_bytes {
            return Err(GitError::Limit);
        }
        Ok(())
    }

    fn step(&mut self) -> Result<(), GitError> {
        if let Some(id) = self.order.pop_front() {
            // 앞 브랜치에서 이미 걸은 커밋은 줄이 모두 나갔다
            if !self.walked.contains_key(&id) {
                self.walked.insert(id, self.in_default);
                self.hold(COMMIT_BYTES)?;
                self.entries = 0;
                self.changes(id)?;
            }
            return Ok(());
        }
        let Some(&head) = self.heads.get(self.next_head) else {
            self.done = true;
            return Ok(());
        };
        let compare = self.next_head > 0 && self.first_is_default;
        self.in_default = self.next_head == 0 && self.first_is_default;
        self.next_head += 1;
        let (commits, joined) = self.commits(head, compare)?;
        self.order = if compare && joined {
            commits.into_iter().rev().collect()
        } else {
            commits.into()
        };
        Ok(())
    }

    /// head에서 조상으로 커밋 시각이 늦은 것부터(같으면 먼저 만난 것부터). `compare`면 기본 브랜치에서 닿는 커밋 앞에서
    /// 멈추고(앞 브랜치에서 걸은 커밋은 지나간다 — 공통 조상을 찾으려고) 그런 커밋을 만났는지 함께 돌려준다.
    /// 아니면 이미 걸은 커밋 앞에서 멈춘다(그 조상도 모두 걸었다)
    fn commits(
        &mut self,
        head: ObjectId,
        compare: bool,
    ) -> Result<(Vec<ObjectId>, bool), GitError> {
        let stop = |walked: &HashMap<ObjectId, bool>, id: &ObjectId| {
            if compare {
                walked.get(id) == Some(&true)
            } else {
                walked.contains_key(id)
            }
        };
        if stop(&self.walked, &head) {
            return Ok((Vec::new(), true));
        }
        let available = self.pack.limits.max_walk_bytes.saturating_sub(self.bytes);
        let within_budget = |count: usize| count.saturating_mul(DAG_COMMIT_BYTES) <= available;
        if !within_budget(1) {
            return Err(GitError::Limit);
        }
        let (mut out, mut joined, mut sequence) = (Vec::new(), false, 0u64);
        let mut queue = BinaryHeap::new();
        let mut queued = HashSet::from([head]);
        let mut parents = HashMap::new();
        let first = self.pack.commit(&head, &mut self.work)?;
        queue.push((first.time, Reverse(sequence), head));
        parents.insert(head, first.parents);
        while let Some((_, _, id)) = queue.pop() {
            out.push(id);
            for parent in parents.remove(&id).unwrap_or_default() {
                if stop(&self.walked, &parent) {
                    joined = true;
                } else if !queued.contains(&parent) {
                    if !within_budget(queued.len().saturating_add(1)) {
                        return Err(GitError::Limit);
                    }
                    queued.insert(parent);
                    let commit = self.pack.commit(&parent, &mut self.work)?;
                    sequence += 1;
                    queue.push((commit.time, Reverse(sequence), parent));
                    parents.insert(parent, commit.parents);
                }
            }
        }
        Ok((out, joined))
    }

    /// 커밋 하나의 줄: 첫 부모와의 트리 차이(뿌리 커밋은 모든 항목)
    fn changes(&mut self, id: ObjectId) -> Result<(), GitError> {
        let commit = self.pack.commit(&id, &mut self.work)?;
        let parents = &commit.parents[..commit.parents.len().min(1)];
        if parents.is_empty() {
            self.diff(id, None, commit.tree, &mut Vec::new(), 0)?;
        }
        for parent in parents {
            let old = self.pack.commit(parent, &mut self.work)?.tree;
            self.diff(id, Some(old), commit.tree, &mut Vec::new(), 0)?;
        }
        Ok(())
    }

    fn diff(
        &mut self,
        commit: ObjectId,
        old: Option<ObjectId>,
        new: ObjectId,
        path: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), GitError> {
        if old == Some(new) {
            return Ok(());
        }
        if depth > self.pack.limits.max_tree_depth {
            return Err(GitError::Limit);
        }
        let after = self.pack.tree(&new, &mut self.work)?;
        let before = match old {
            Some(old) => self.pack.tree(&old, &mut self.work)?,
            None => Vec::new(),
        };
        // 같은 하위 트리를 여러 이름으로 가리키면 펼칠 항목이 거듭제곱으로 는다: 커밋 하나에서 견주는 항목 수에 상한
        self.entries = self
            .entries
            .saturating_add((after.len() + before.len()) as u64);
        if self.entries > self.pack.limits.max_commit_entries {
            return Err(GitError::Limit);
        }
        let mut at = 0;
        for item in &after {
            while at < before.len() && order(&before[at], item) == Ordering::Less {
                at += 1;
            }
            let same = before
                .get(at)
                .filter(|other| order(other, item) == Ordering::Equal);
            let len = path.len();
            path.extend_from_slice(&item.name);
            if item.mode == TREE {
                path.push(b'/');
                self.diff(
                    commit,
                    same.map(|other| other.oid),
                    item.oid,
                    path,
                    depth + 1,
                )?;
            } else if same.is_none_or(|other| (other.mode, other.oid) != (item.mode, item.oid)) {
                self.emit(commit, path, item)?;
            }
            path.truncate(len);
        }
        Ok(())
    }

    fn emit(&mut self, commit: ObjectId, path: &[u8], item: &TreeEntry) -> Result<(), GitError> {
        if !self.seen.insert((path.to_vec(), item.oid)) {
            return Ok(());
        }
        // 기억 한 칸(남는다)과 내지 않은 줄 하나(낼 때 돌려받는다)
        self.hold(SEEN_BYTES + ROW_BYTES + 2 * path.len())?;
        let size = if item.mode == GITLINK {
            None
        } else {
            self.pack.blob_size(&item.oid, &mut self.work)?
        };
        self.rows.push_back(Row {
            commit,
            path: path.to_vec(),
            blob: item.oid,
            size,
            mode: item.mode,
        });
        Ok(())
    }
}

impl Iterator for Walk {
    type Item = Result<Row, GitError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.rows.is_empty() && !self.done {
            if let Err(error) = self.step() {
                self.done = true;
                // 멈춘 커밋의 쌓인 줄은 내지 않는다(그 커밋을 다 걷지 못했다)
                self.rows.clear();
                return Some(Err(error));
            }
        }
        let row = self.rows.pop_front()?;
        self.bytes = self.bytes.saturating_sub(ROW_BYTES + row.path.len());
        Some(Ok(row))
    }
}
