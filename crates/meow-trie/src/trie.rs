//! Domain trie with two representations:
//!
//! * **Building** — a flat node vector plus one hash map of `(parent,
//!   label-id) → child` edges and one label interner. Insert is O(labels)
//!   with no per-node heap objects; the same structure answers searches so
//!   callers that never seal (hosts tables, fake-IP filters) still work.
//! * **Sealed** — a breadth-first node array where each node is 8 bytes
//!   (label offset + first-child index with a 3-bit value mask), the
//!   children of a node are one contiguous, label-sorted run, all label
//!   bytes live in a single deduplicated `.`-terminated arena, and values
//!   live in one side table indexed by a sampled rank over the value masks.
//!   A sealed trie holds exactly four heap allocations regardless of size.
//!
//! Semantics (unchanged): `exact` beats `*.` (one extra label) beats `.`
//! (any depth) at the deepest matching node; `+.x` is `*.x` and `.x`
//! together; first insert wins per (node, kind) under [`DomainTrie::insert`]
//! — [`DomainTrie::insert_overwrite`] makes the LAST insert win instead
//! (mihomo `node.setData` parity, used by the nameserver-policy builder).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

pub struct DomainTrie<T: Clone + 'static> {
    state: TrieState<T>,
    len: usize,
}

enum TrieState<T> {
    Building(Builder<T>),
    Sealed(Sealed<T>),
}

const MASK_EXACT: u8 = 1;
const MASK_DOT: u8 = 2;
const MASK_HAS_STAR: u8 = 4;
const VALUE_MASK: u8 = MASK_EXACT | MASK_DOT;

#[derive(Clone, Copy)]
enum MatchKind {
    Exact,
    Dot,
}

/// Slot-write policy distinguishing [`DomainTrie::insert`] from
/// [`DomainTrie::insert_overwrite`].
#[derive(Clone, Copy)]
enum InsertMode {
    /// `Option::get_or_insert`: the first insert into a (node, kind) slot
    /// wins; later inserts into the same slot are dropped.
    FirstWins,
    /// Direct assignment: the last insert into a slot wins — mihomo's
    /// `node.setData` overwrite semantics.
    Overwrite,
}

// ---------------------------------------------------------------------------
// Hashing: fixed-width integer keys (edges) and short byte strings (labels)
// go through one multiplicative hasher — SipHash would dominate build time
// for a million-domain geosite load.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FastHasher(u64);

const HASH_MUL: u64 = 0x9E37_79B9_7F4A_7C15;

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(29) ^ word).wrapping_mul(HASH_MUL);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        // Fold the high bits down: hashbrown takes its tag from the top
        // seven bits and its bucket from the low bits.
        self.0 ^ (self.0 >> 32)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_le_bytes(*chunk));
        }
        if !rest.is_empty() {
            let mut buf = [0u8; 8];
            buf[..rest.len()].copy_from_slice(rest);
            self.mix(u64::from_le_bytes(buf));
        }
        self.mix(bytes.len() as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

type FastBuild = BuildHasherDefault<FastHasher>;

// ---------------------------------------------------------------------------
// Build phase
// ---------------------------------------------------------------------------

struct BuildNode<T> {
    label: u32,
    exact: Option<T>,
    dot: Option<T>,
    has_star: bool,
}

struct Builder<T> {
    /// Index 0 is the root (created lazily on first insert).
    nodes: Vec<BuildNode<T>>,
    /// `(parent node, label id) → child node`.
    edges: HashMap<(u32, u32), u32, FastBuild>,
    /// Interned labels; id 0 is the empty root label.
    labels: HashMap<Box<str>, u32, FastBuild>,
}

impl<T> Builder<T> {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: HashMap::default(),
            labels: HashMap::default(),
        }
    }

    fn ensure_root(&mut self) {
        if self.nodes.is_empty() {
            self.labels.insert(Box::from(""), 0);
            self.nodes.push(BuildNode {
                label: 0,
                exact: None,
                dot: None,
                has_star: false,
            });
        }
    }

    fn child_or_insert(&mut self, parent: u32, label: &str) -> u32 {
        let id = match self.labels.get(label) {
            Some(&id) => id,
            None => {
                let id = u32::try_from(self.labels.len()).expect("label id overflow");
                self.labels.insert(Box::from(label), id);
                id
            }
        };
        match self.edges.entry((parent, id)) {
            Entry::Occupied(e) => *e.get(),
            Entry::Vacant(e) => {
                let next = u32::try_from(self.nodes.len()).expect("node index overflow");
                e.insert(next);
                self.nodes.push(BuildNode {
                    label: id,
                    exact: None,
                    dot: None,
                    has_star: false,
                });
                next
            }
        }
    }

    #[inline]
    fn child(&self, parent: u32, label: &str) -> Option<u32> {
        let id = *self.labels.get(label)?;
        self.edges.get(&(parent, id)).copied()
    }

    /// Child lookup with an ASCII-case-insensitive label: stored labels are
    /// lower-case, so lower the query label into a stack buffer first.
    fn child_ci(&self, parent: u32, label: &str) -> Option<u32> {
        if !label.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.child(parent, label);
        }
        let mut buf = [0u8; 256];
        if label.len() <= buf.len() {
            let lower = &mut buf[..label.len()];
            lower.copy_from_slice(label.as_bytes());
            lower.make_ascii_lowercase();
            // ASCII case folding preserves UTF-8 validity.
            let lower = std::str::from_utf8(lower).ok()?;
            self.child(parent, lower)
        } else {
            self.child(parent, &label.to_ascii_lowercase())
        }
    }

    fn into_sealed(mut self) -> Sealed<T> {
        self.ensure_root();
        let n = self.nodes.len();
        assert!(
            n < (1 << MASK_SHIFT),
            "DomainTrie: sealed form supports at most 2^29 nodes"
        );

        // CSR grouping of children by parent (edges are unordered). The
        // fill pass advances each parent's cursor in place, so afterwards
        // `bounds[p]` is the *end* of parent p's run and `bounds[p - 1]`
        // (or 0) its start — one array instead of start + cursor copies,
        // which matters because the edge map is still alive here.
        let mut bounds = vec![0u32; n + 1];
        for &(parent, _) in self.edges.keys() {
            bounds[parent as usize + 1] += 1;
        }
        for i in 0..n {
            bounds[i + 1] += bounds[i];
        }
        let mut children_old = vec![0u32; n.saturating_sub(1)];
        for (&(parent, _), &child) in &self.edges {
            let slot = &mut bounds[parent as usize];
            children_old[*slot as usize] = child;
            *slot += 1;
        }
        self.edges = HashMap::default();
        let run = |p: usize| -> std::ops::Range<usize> {
            let start = if p == 0 { 0 } else { bounds[p - 1] as usize };
            start..bounds[p] as usize
        };

        // Label id → bytes, for sorting children and building the arena.
        let mut label_by_id: Vec<&str> = vec![""; self.labels.len()];
        for (label, &id) in &self.labels {
            label_by_id[id as usize] = label;
        }
        let nodes = &self.nodes;
        for p in 0..n {
            let group = &mut children_old[run(p)];
            group.sort_unstable_by(|&a, &b| {
                let la = label_by_id[nodes[a as usize].label as usize].as_bytes();
                let lb = label_by_id[nodes[b as usize].label as usize].as_bytes();
                la.cmp(lb)
            });
        }

        // Breadth-first renumbering: every node's children become one
        // contiguous run, and runs appear in node order, so `first_child`
        // of node i+1 doubles as the end of node i's run.
        let mut order: Vec<u32> = Vec::with_capacity(n);
        let mut first_child: Vec<u32> = Vec::with_capacity(n + 1);
        order.push(0);
        let mut i = 0;
        while i < order.len() {
            let old = order[i] as usize;
            first_child.push(order.len() as u32);
            order.extend_from_slice(&children_old[run(old)]);
            i += 1;
        }
        debug_assert_eq!(order.len(), n);
        drop(children_old);
        drop(bounds);

        // Arena: every label followed by a `.` terminator (labels come from
        // splitting on `.`, so the byte never occurs inside one). Nodes then
        // need only an offset, and comparisons read straight from the arena.
        let total_label_bytes: usize = label_by_id.iter().map(|l| l.len() + 1).sum();
        assert!(
            u32::try_from(total_label_bytes).is_ok(),
            "DomainTrie: label arena exceeds u32 range"
        );
        let mut label_offset: Vec<u32> = Vec::with_capacity(label_by_id.len());
        let mut labels: Vec<u8> = Vec::with_capacity(total_label_bytes);
        for label in &label_by_id {
            label_offset.push(labels.len() as u32);
            labels.extend_from_slice(label.as_bytes());
            labels.push(b'.');
        }
        drop(label_by_id);

        let mut sealed_nodes: Vec<Node> = Vec::with_capacity(n + 1);
        let mut values: Vec<T> = Vec::new();
        let mut value_base: Vec<u32> = Vec::with_capacity(n / VALUE_BLOCK + 1);
        for (new_idx, &old) in order.iter().enumerate() {
            if new_idx % VALUE_BLOCK == 0 {
                value_base.push(u32::try_from(values.len()).expect("value index overflow"));
            }
            let node = &mut self.nodes[old as usize];
            let mut mask = 0u8;
            if let Some(v) = node.exact.take() {
                values.push(v);
                mask |= MASK_EXACT;
            }
            if let Some(v) = node.dot.take() {
                values.push(v);
                mask |= MASK_DOT;
            }
            if node.has_star {
                mask |= MASK_HAS_STAR;
            }
            sealed_nodes.push(Node {
                label: label_offset[node.label as usize],
                child_mask: first_child[new_idx] | (u32::from(mask) << MASK_SHIFT),
            });
        }
        // Sentinel: end of the last node's child run.
        sealed_nodes.push(Node {
            label: 0,
            child_mask: n as u32,
        });

        Sealed {
            nodes: sealed_nodes.into_boxed_slice(),
            values: values.into_boxed_slice(),
            value_base: value_base.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
        }
    }
}

// ---------------------------------------------------------------------------
// Sealed phase
// ---------------------------------------------------------------------------

const MASK_SHIFT: u32 = 29;
const CHILD_MASK: u32 = (1 << MASK_SHIFT) - 1;
/// Nodes per `value_base` sample. Value lookups (only on the hit path, for
/// non-ZST values) popcount at most this many masks.
const VALUE_BLOCK: usize = 32;

/// One sealed node. `label` is the byte offset of this node's label in the
/// arena; `child_mask` packs the index of the first child (low 29 bits) with
/// the value-presence mask (high 3 bits).
#[derive(Clone, Copy)]
struct Node {
    label: u32,
    child_mask: u32,
}

impl Node {
    #[inline]
    fn first_child(self) -> usize {
        (self.child_mask & CHILD_MASK) as usize
    }

    #[inline]
    fn mask(self) -> u8 {
        (self.child_mask >> MASK_SHIFT) as u8
    }

    #[inline]
    fn has_star(self) -> bool {
        (self.mask() & MASK_HAS_STAR) != 0
    }
}

struct Sealed<T> {
    /// `n + 1` entries; the trailing sentinel closes the last child run.
    nodes: Box<[Node]>,
    /// Present values in node order, exact/star/dot within a node.
    values: Box<[T]>,
    /// `values` index of the first value in each `VALUE_BLOCK`-node block.
    value_base: Box<[u32]>,
    /// Deduplicated labels, each terminated by `.`.
    labels: Box<[u8]>,
}

impl<T> Sealed<T> {
    /// Byte-wise compare of the `.`-terminated label at `offset` against a
    /// query label (which never contains `.`). Orders exactly like
    /// `stored.cmp(query)` on the untermimated bytes, which is the order the
    /// child runs were sorted in.
    #[inline]
    fn cmp_label<const CI: bool>(&self, offset: u32, query: &[u8]) -> Ordering {
        let stored = &self.labels[offset as usize..];
        for (i, &q) in query.iter().enumerate() {
            let s = stored[i];
            if s == b'.' {
                return Ordering::Less;
            }
            let q = if CI { q.to_ascii_lowercase() } else { q };
            match s.cmp(&q) {
                Ordering::Equal => {}
                non_eq => return non_eq,
            }
        }
        if stored[query.len()] == b'.' {
            Ordering::Equal
        } else {
            Ordering::Greater
        }
    }

    #[inline]
    fn children(&self, node: usize) -> (usize, &[Node]) {
        let start = self.nodes[node].first_child();
        let end = self.nodes[node + 1].first_child();
        (start, &self.nodes[start..end])
    }

    #[inline]
    fn find_child<const CI: bool>(&self, node: usize, label: &[u8]) -> Option<usize> {
        let (start, children) = self.children(node);
        children
            .binary_search_by(|c| self.cmp_label::<CI>(c.label, label))
            .ok()
            .map(|i| start + i)
    }

    #[inline]
    fn find_star_child(&self, node: usize) -> Option<usize> {
        let (start, children) = self.children(node);
        // '*' (0x2A) sorts before '-', '0'-'9', and 'a'-'z', so it is almost
        // always the first child. Check index 0 directly before falling back
        // to binary search.
        if let Some(first) = children.first() {
            let off = first.label as usize;
            if self.labels[off] == b'*' && self.labels[off + 1] == b'.' {
                return Some(start);
            }
        }
        children
            .binary_search_by(|c| self.cmp_label::<false>(c.label, b"*"))
            .ok()
            .map(|i| start + i)
    }

    /// Index into `values` of this node's first value: sampled base plus
    /// the popcount of every earlier value mask in the block. Free for ZST values.
    #[inline]
    fn value_index(&self, node: usize) -> usize {
        if std::mem::size_of::<T>() == 0 {
            return 0;
        }
        let block = node / VALUE_BLOCK;
        let mut idx = self.value_base[block] as usize;
        for n in &self.nodes[block * VALUE_BLOCK..node] {
            idx += (n.mask() & VALUE_MASK).count_ones() as usize;
        }
        idx
    }

    #[inline]
    fn exact(&self, node: usize) -> Option<&T> {
        let mask = self.nodes[node].mask();
        (mask & MASK_EXACT != 0).then(|| &self.values[self.value_index(node)])
    }

    #[inline]
    fn dot(&self, node: usize) -> Option<&T> {
        let mask = self.nodes[node].mask();
        (mask & MASK_DOT != 0)
            .then(|| &self.values[self.value_index(node) + usize::from(mask & MASK_EXACT)])
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

impl<T: Clone + 'static> DomainTrie<T> {
    pub fn new() -> Self {
        DomainTrie {
            state: TrieState::Building(Builder::new()),
            len: 0,
        }
    }

    /// Insert `data` under `domain`; when a key lands on an
    /// already-occupied (node, kind) slot the FIRST insert wins.
    ///
    /// Trailing dots are stripped, as `search` strips them from queries,
    /// so a fully qualified key like `example.com.` is stored and matched
    /// as `example.com`. A key that is only dots is rejected (`false`).
    ///
    /// Insert-side case folding is `str::to_lowercase` (full Unicode),
    /// while `search`'s case-insensitive path folds ASCII only — a key
    /// like `Ä.x` is stored as `ä.x`, so a query containing `Ä` misses
    /// and already-lowercase `ä.x` hits (inherited asymmetry; real IDN
    /// input arrives as punycode).
    ///
    /// On a sealed trie the call is a silent no-op that still returns
    /// `true` and bumps the internal `len` counter — `is_empty` can
    /// then report `false` for a trie whose writes were all dropped
    /// (inherited accounting quirk: finish inserting before `seal`).
    pub fn insert(&mut self, domain: &str, data: T) -> bool {
        self.insert_inner(domain, data, InsertMode::FirstWins)
    }

    /// Like [`Self::insert`] — same validation, same lowercasing, same `+.`
    /// dual-slot write — except a collision on a (node, kind) slot is won
    /// by the LAST insert (direct overwrite; mihomo `node.setData`
    /// parity). The nameserver-policy builder uses this so that two keys
    /// colliding on one slot resolve to the document-last key.
    ///
    /// Like [`Self::insert`], a call on a sealed trie is silently
    /// ignored — it still returns `true` and bumps `len`, though.
    pub fn insert_overwrite(&mut self, domain: &str, data: T) -> bool {
        self.insert_inner(domain, data, InsertMode::Overwrite)
    }

    fn insert_inner(&mut self, domain: &str, data: T, mode: InsertMode) -> bool {
        let lowered: Cow<'_, str> = match validate_and_classify(domain, true) {
            DomainClass::Invalid => return false,
            DomainClass::AsciiLower => Cow::Borrowed(domain),
            DomainClass::AsciiMixed => Cow::Owned(domain.to_ascii_lowercase()),
            DomainClass::NonAscii => Cow::Owned(domain.to_lowercase()),
        };
        let domain = &*lowered;

        // Upstream `+.` (domain.go Insert): the apex domain itself plus
        // subdomains at any depth — i.e. the bare path AND the `""`
        // dot-wildcard path.
        if let Some(rest) = domain.strip_prefix("+.") {
            self.insert_into_tree(rest, data.clone(), MatchKind::Exact, mode);
            self.insert_into_tree(rest, data, MatchKind::Dot, mode);
            self.len += 2;
            return true;
        }

        if let Some(rest) = domain.strip_prefix('.') {
            self.insert_into_tree(rest, data, MatchKind::Dot, mode);
            self.len += 1;
            return true;
        }

        self.insert_into_tree(domain, data, MatchKind::Exact, mode);
        self.len += 1;
        true
    }

    fn insert_into_tree(&mut self, base_domain: &str, value: T, kind: MatchKind, mode: InsertMode) {
        let TrieState::Building(builder) = &mut self.state else {
            return;
        };
        builder.ensure_root();
        let mut node = 0u32;
        for label in base_domain.rsplit('.') {
            if label == "*" {
                builder.nodes[node as usize].has_star = true;
            }
            node = builder.child_or_insert(node, label);
        }
        let slot = &mut builder.nodes[node as usize];
        let slot = match kind {
            MatchKind::Exact => &mut slot.exact,
            MatchKind::Dot => &mut slot.dot,
        };
        match mode {
            InsertMode::FirstWins => {
                slot.get_or_insert(value);
            }
            InsertMode::Overwrite => {
                *slot = Some(value);
            }
        }
    }

    /// Freeze the trie into its compact breadth-first layout. Idempotent.
    /// A sealed trie ignores further inserts.
    pub fn seal(&mut self) {
        if let TrieState::Building(_) = &self.state {
            let old = std::mem::replace(&mut self.state, TrieState::Building(Builder::new()));
            if let TrieState::Building(builder) = old {
                self.state = TrieState::Sealed(builder.into_sealed());
            }
        }
    }

    pub fn search(&self, domain: &str) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        match validate_and_classify(domain, false) {
            DomainClass::Invalid => None,
            DomainClass::AsciiLower => self.search_best::<false>(domain),
            DomainClass::AsciiMixed => self.search_best::<true>(domain),
            DomainClass::NonAscii => {
                let lower = domain.to_lowercase();
                self.search_best::<false>(&lower)
            }
        }
    }

    /// Search with a pre-lowercased domain. Skips the case-folding check.
    pub fn search_normalized(&self, domain_lower: &str) -> Option<&T> {
        if self.len == 0
            || matches!(
                validate_and_classify(domain_lower, false),
                DomainClass::Invalid
            )
        {
            return None;
        }
        self.search_best::<false>(domain_lower)
    }

    /// Search with a pre-lowercased domain, returning the **minimum** value
    /// among all patterns matching the query — not the most-specific one.
    ///
    /// [`Self::search_normalized`] answers "which pattern is the best match"
    /// (exact beats wildcard, deeper beats shallower). First-match-wins rule
    /// engines need a different question answered: "what is the smallest rule
    /// index whose pattern matches this host". This walks the same path but
    /// folds the minimum over every matching exact/star/dot value.
    pub fn search_min_normalized(&self, domain_lower: &str) -> Option<&T>
    where
        T: Ord,
    {
        if self.len == 0
            || matches!(
                validate_and_classify(domain_lower, false),
                DomainClass::Invalid
            )
        {
            return None;
        }
        let mut best: Option<&T> = None;
        match &self.state {
            TrieState::Building(b) => search_min_builder(b, 0, domain_lower, &mut best),
            TrieState::Sealed(s) => search_min_sealed(s, 0, domain_lower, &mut best),
        }
        best
    }

    /// Most-specific match, matching Go mihomo `DomainTrie.search` priority:
    /// 1. exact child label
    /// 2. `*` wildcard child label
    /// 3. `.` dot-wildcard at the current node
    fn search_best<const CI: bool>(&self, query: &str) -> Option<&T> {
        match &self.state {
            TrieState::Building(b) => search_builder::<T, CI>(b, 0, query),
            TrieState::Sealed(s) => search_sealed::<T, CI>(s, 0, query),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Clone, Copy)]
enum DomainClass {
    Invalid,
    AsciiLower,
    AsciiMixed,
    NonAscii,
}

/// Validates a domain pattern or query identically to Go mihomo's
/// `ValidAndSplitDomain` (`component/trie/domain.go`) and classifies its
/// casing/ASCII-ness in a single byte pass.
#[inline]
fn validate_and_classify(domain: &str, allow_leading_dot: bool) -> DomainClass {
    let bytes = domain.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return DomainClass::Invalid;
    }
    if bytes[len - 1] == b'.' {
        return DomainClass::Invalid;
    }
    if bytes[0].is_ascii_whitespace() || bytes[len - 1].is_ascii_whitespace() {
        return DomainClass::Invalid;
    }
    if !allow_leading_dot && bytes[0] == b'.' {
        return DomainClass::Invalid;
    }

    let mut has_upper = false;
    let mut has_non_ascii = false;
    let mut has_wildcard = false;
    let mut prev_dot = false;

    for &b in bytes {
        if b == b'.' {
            if prev_dot {
                return DomainClass::Invalid;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
            if b >= 0x80 {
                has_non_ascii = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            } else if b == b'+' || b == b'*' {
                has_wildcard = true;
            }
        }
    }

    if has_non_ascii
        && (domain.chars().next().is_some_and(char::is_whitespace)
            || domain.chars().next_back().is_some_and(char::is_whitespace))
    {
        return DomainClass::Invalid;
    }

    if has_wildcard && !validate_wildcards(domain) {
        return DomainClass::Invalid;
    }

    if has_non_ascii {
        DomainClass::NonAscii
    } else if has_upper {
        DomainClass::AsciiMixed
    } else {
        DomainClass::AsciiLower
    }
}

#[cold]
fn validate_wildcards(domain: &str) -> bool {
    let has_dot = domain.contains('.');
    for (i, part) in domain.split('.').enumerate() {
        if part.contains('+') && (part != "+" || i != 0 || !has_dot) {
            return false;
        }
        if part.contains('*') && part != "*" {
            return false;
        }
    }
    true
}

fn search_builder<'a, T, const CI: bool>(b: &'a Builder<T>, node: u32, rem: &str) -> Option<&'a T> {
    if rem.is_empty() {
        return b.nodes[node as usize].exact.as_ref();
    }
    let (prefix, label) = match rem.rsplit_once('.') {
        Some((p, l)) => (p, l),
        None => ("", rem),
    };
    let child = if CI {
        b.child_ci(node, label)
    } else {
        b.child(node, label)
    };
    if let Some(child) = child {
        if let Some(v) = search_builder::<T, CI>(b, child, prefix) {
            return Some(v);
        }
    }
    if b.nodes[node as usize].has_star {
        if let Some(child) = b.child(node, "*") {
            if let Some(v) = search_builder::<T, CI>(b, child, prefix) {
                return Some(v);
            }
        }
    }
    b.nodes[node as usize].dot.as_ref()
}

fn search_sealed<'a, T, const CI: bool>(s: &'a Sealed<T>, node: usize, rem: &str) -> Option<&'a T> {
    if rem.is_empty() {
        return s.exact(node);
    }
    let (prefix, label) = match rem.rsplit_once('.') {
        Some((p, l)) => (p, l),
        None => ("", rem),
    };
    if let Some(child) = s.find_child::<CI>(node, label.as_bytes()) {
        if let Some(v) = search_sealed::<T, CI>(s, child, prefix) {
            return Some(v);
        }
    }
    if s.nodes[node].has_star() {
        if let Some(child) = s.find_star_child(node) {
            if let Some(v) = search_sealed::<T, CI>(s, child, prefix) {
                return Some(v);
            }
        }
    }
    s.dot(node)
}

fn search_min_builder<'a, T: Ord>(
    b: &'a Builder<T>,
    node: u32,
    rem: &str,
    best: &mut Option<&'a T>,
) {
    if rem.is_empty() {
        fold_min(best, b.nodes[node as usize].exact.as_ref());
        return;
    }
    fold_min(best, b.nodes[node as usize].dot.as_ref());
    let (prefix, label) = match rem.rsplit_once('.') {
        Some((p, l)) => (p, l),
        None => ("", rem),
    };
    if let Some(child) = b.child(node, label) {
        search_min_builder(b, child, prefix, best);
    }
    if b.nodes[node as usize].has_star {
        if let Some(child) = b.child(node, "*") {
            search_min_builder(b, child, prefix, best);
        }
    }
}

fn search_min_sealed<'a, T: Ord>(
    s: &'a Sealed<T>,
    node: usize,
    rem: &str,
    best: &mut Option<&'a T>,
) {
    if rem.is_empty() {
        fold_min(best, s.exact(node));
        return;
    }
    fold_min(best, s.dot(node));
    let (prefix, label) = match rem.rsplit_once('.') {
        Some((p, l)) => (p, l),
        None => ("", rem),
    };
    if let Some(child) = s.find_child::<false>(node, label.as_bytes()) {
        search_min_sealed(s, child, prefix, best);
    }
    if s.nodes[node].has_star() {
        if let Some(child) = s.find_star_child(node) {
            search_min_sealed(s, child, prefix, best);
        }
    }
}

fn fold_min<'a, T: Ord>(best: &mut Option<&'a T>, candidate: Option<&'a T>) {
    if let Some(candidate) = candidate {
        match best {
            Some(current) if *current <= candidate => {}
            _ => *best = Some(candidate),
        }
    }
}

impl<T: Clone + 'static> Default for DomainTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    struct NaiveMatcher {
        patterns: Vec<String>,
    }

    impl NaiveMatcher {
        fn new(patterns: &[String]) -> Self {
            NaiveMatcher {
                patterns: patterns.iter().map(|p| p.to_lowercase()).collect(),
            }
        }

        fn matches(&self, query: &str) -> bool {
            let q = query.to_lowercase();
            for pat in &self.patterns {
                if let Some(rest) = pat.strip_prefix("+.") {
                    if q == rest || q.ends_with(&format!(".{rest}")) {
                        return true;
                    }
                } else if let Some(rest) = pat.strip_prefix("*.") {
                    if let Some(prefix) = q.strip_suffix(&format!(".{rest}")) {
                        if !prefix.is_empty() && !prefix.contains('.') {
                            return true;
                        }
                    }
                } else if let Some(rest) = pat.strip_prefix('.') {
                    if q.ends_with(&format!(".{rest}")) {
                        return true;
                    }
                } else if q == pat.as_str() {
                    return true;
                }
            }
            false
        }
    }

    fn build_trie(patterns: &[String]) -> DomainTrie<bool> {
        let mut trie = DomainTrie::new();
        for p in patterns {
            trie.insert(p, true);
        }
        trie
    }

    proptest! {
        #[test]
        fn matches_naive_reference(
            patterns in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,3}|\\*\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\+\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}",
                1..=20,
            ),
            queries in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,4}",
                1..=10,
            ),
        ) {
            let trie = build_trie(&patterns);
            let naive = NaiveMatcher::new(&patterns);
            for q in &queries {
                let trie_hit = trie.search(q).is_some();
                let naive_hit = naive.matches(q);
                prop_assert_eq!(
                    trie_hit,
                    naive_hit,
                    "divergence on query {:?} with patterns {:?}",
                    q,
                    patterns
                );
            }
        }

        #[test]
        fn matches_naive_reference_zst(
            patterns in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,3}|\\*\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\+\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}",
                1..=20,
            ),
            queries in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,4}",
                1..=10,
            ),
        ) {
            let mut trie: DomainTrie<()> = DomainTrie::new();
            for p in &patterns {
                trie.insert(p, ());
            }
            let naive = NaiveMatcher::new(&patterns);
            for q in &queries {
                let trie_hit = trie.search(q).is_some();
                let naive_hit = naive.matches(q);
                prop_assert_eq!(
                    trie_hit,
                    naive_hit,
                    "ZST divergence on query {:?} with patterns {:?}",
                    q,
                    patterns
                );
            }
        }

        #[test]
        fn sealed_matches_unsealed(
            patterns in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,3}|\\*\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\+\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}|\\.[a-z]{1,5}(\\.[a-z]{1,5}){0,2}",
                1..=20,
            ),
            queries in proptest::collection::vec(
                "[a-z]{1,5}(\\.[a-z]{1,5}){0,4}",
                1..=10,
            ),
        ) {
            let mut trie = build_trie(&patterns);
            let unsealed_results: Vec<_> = queries.iter().map(|q| trie.search(q).copied()).collect();
            trie.seal();
            for (q, expected) in queries.iter().zip(unsealed_results.iter()) {
                let sealed_result = trie.search(q).copied();
                prop_assert_eq!(
                    sealed_result,
                    *expected,
                    "sealed/unsealed divergence on query {:?}",
                    q,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_insert_and_search() {
        let mut trie = DomainTrie::new();
        trie.insert("example.com", 1);
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("www.example.com"), None);
        assert_eq!(trie.search("foo.com"), None);
    }

    /// Mihomo parity (`ValidAndSplitDomain`): trailing dots are rejected on
    /// both insert and search, and dots-only keys are rejected.
    #[test]
    fn trailing_dot_keys_are_rejected() {
        let mut trie = DomainTrie::new();
        assert!(!trie.insert("exact.test.", 1));
        assert!(!trie.insert("*.star.test.", 2));
        assert!(!trie.insert("+.plus.test..", 3));
        assert!(!trie.insert(".", 4));
        assert!(!trie.insert("...", 4));
        assert!(trie.is_empty());

        assert!(trie.insert("exact.test", 1));
        assert_eq!(trie.search("exact.test"), Some(&1));
        assert_eq!(trie.search("exact.test."), None);
        trie.seal();
        assert_eq!(trie.search("exact.test"), Some(&1));
        assert_eq!(trie.search("exact.test."), None);
    }

    #[test]
    fn test_wildcard() {
        let mut trie = DomainTrie::new();
        trie.insert("*.example.com", 1);
        assert_eq!(trie.search("www.example.com"), Some(&1));
        assert_eq!(trie.search("foo.example.com"), Some(&1));
        assert_eq!(trie.search("example.com"), None);
        assert_eq!(trie.search("a.b.example.com"), None);
    }

    #[test]
    fn test_dot_wildcard() {
        let mut trie = DomainTrie::new();
        trie.insert(".example.com", 1);
        assert_eq!(trie.search("example.com"), None);
        assert_eq!(trie.search("www.example.com"), Some(&1));
        assert_eq!(trie.search("a.b.example.com"), Some(&1));
    }

    #[test]
    fn test_plus_wildcard() {
        let mut trie = DomainTrie::new();
        trie.insert("+.example.com", 1);
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("www.example.com"), Some(&1));
        assert_eq!(trie.search("a.b.example.com"), Some(&1));
    }

    #[test]
    fn test_priority() {
        let mut trie = DomainTrie::new();
        trie.insert("www.example.com", 1);
        trie.insert("*.example.com", 2);
        trie.insert(".example.com", 3);
        assert_eq!(trie.search("www.example.com"), Some(&1));
        assert_eq!(trie.search("foo.example.com"), Some(&2));
        assert_eq!(trie.search("a.b.example.com"), Some(&3));
    }

    #[test]
    fn test_case_insensitive() {
        let mut trie = DomainTrie::new();
        trie.insert("Example.COM", 1);
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("EXAMPLE.COM"), Some(&1));
    }

    #[test]
    fn search_min_folds_across_all_matching_patterns() {
        let mut trie = DomainTrie::new();
        trie.insert("+.a.com", 1);
        trie.insert("+.b.a.com", 3);
        trie.insert("x.b.a.com", 7);

        // Most-specific search prefers the exact/deepest pattern...
        assert_eq!(trie.search_normalized("x.b.a.com"), Some(&7));
        // ...min search folds the minimum over every matching pattern.
        assert_eq!(trie.search_min_normalized("x.b.a.com"), Some(&1));
        assert_eq!(trie.search_min_normalized("y.b.a.com"), Some(&1));
        assert_eq!(trie.search_min_normalized("deep.y.b.a.com"), Some(&1));
        assert_eq!(trie.search_min_normalized("unrelated.com"), None);

        // Sealed trie must agree with the building trie.
        trie.seal();
        assert_eq!(trie.search_min_normalized("x.b.a.com"), Some(&1));
        assert_eq!(trie.search_min_normalized("deep.y.b.a.com"), Some(&1));
        assert_eq!(trie.search_min_normalized("unrelated.com"), None);
    }

    #[test]
    fn search_min_sees_star_dot_and_exact_values() {
        let mut trie = DomainTrie::new();
        trie.insert("exact.example.com", 9);
        trie.insert("*.example.com", 4);
        trie.insert(".example.com", 6);
        trie.seal();

        // exact(9) vs star(4, one label) vs dot(6): min of the matching set.
        assert_eq!(trie.search_min_normalized("exact.example.com"), Some(&4));
        // Two labels below: star no longer applies, dot(6) does.
        assert_eq!(trie.search_min_normalized("a.b.example.com"), Some(&6));
        // Apex: only an exact pattern could match, none present.
        assert_eq!(trie.search_min_normalized("example.com"), None);
    }

    #[test]
    fn test_many_exact_domains() {
        let mut trie: DomainTrie<()> = DomainTrie::new();
        for i in 0..200 {
            trie.insert(&format!("domain{i}.com"), ());
        }
        assert!(trie.search("domain0.com").is_some());
        assert!(trie.search("domain199.com").is_some());
        assert!(trie.search("domain200.com").is_none());
    }

    #[test]
    fn test_many_star_wildcards() {
        let mut trie: DomainTrie<()> = DomainTrie::new();
        for i in 0..110 {
            trie.insert(&format!("*.suffix{i}.com"), ());
        }
        assert!(trie.search("www.suffix0.com").is_some());
        assert!(trie.search("foo.suffix50.com").is_some());
        assert!(trie.search("suffix0.com").is_none());
        assert!(trie.search("a.b.suffix0.com").is_none());
    }

    #[test]
    fn test_apex_and_wildcard() {
        let mut trie: DomainTrie<()> = DomainTrie::new();
        for i in 0..60 {
            trie.insert(&format!("exact{i}.com"), ());
        }
        for i in 0..60 {
            trie.insert(&format!("+.wild{i}.com"), ());
        }
        assert!(trie.search("exact0.com").is_some());
        assert!(trie.search("sub.wild0.com").is_some());
        assert!(trie.search("a.b.wild0.com").is_some());
    }

    #[test]
    fn test_trie_map_value_retrieval() {
        let mut trie = DomainTrie::new();
        trie.insert("exact.com", 10);
        trie.insert("*.wild.com", 20);
        trie.insert(".deep.com", 30);
        assert_eq!(trie.search("exact.com"), Some(&10));
        assert_eq!(trie.search("foo.wild.com"), Some(&20));
        assert_eq!(trie.search("a.b.deep.com"), Some(&30));
        assert_eq!(trie.search("other.com"), None);
    }

    #[test]
    fn test_trie_map_first_insert_wins() {
        let mut trie = DomainTrie::new();
        trie.insert("*.example.com", 1);
        trie.insert("*.example.com", 2);
        assert_eq!(trie.search("foo.example.com"), Some(&1));
    }

    #[test]
    fn test_trie_map_deep_dot_overrides_shallow() {
        let mut trie = DomainTrie::new();
        trie.insert(".com", 1);
        trie.insert(".google.com", 2);
        assert_eq!(trie.search("www.google.com"), Some(&2));
        assert_eq!(trie.search("foo.other.com"), Some(&1));
    }

    #[test]
    fn test_trie_map_star_beats_dot_same_level() {
        let mut trie = DomainTrie::new();
        trie.insert("*.example.com", 1);
        trie.insert(".example.com", 2);
        assert_eq!(trie.search("foo.example.com"), Some(&1));
        assert_eq!(trie.search("a.b.example.com"), Some(&2));
    }

    #[test]
    fn test_empty_trie() {
        let trie: DomainTrie<i32> = DomainTrie::new();
        assert!(trie.is_empty());
        assert_eq!(trie.search("anything.com"), None);
    }

    #[test]
    fn test_sealed_search() {
        let mut trie = DomainTrie::new();
        trie.insert("example.com", 1);
        trie.insert("*.example.com", 2);
        trie.insert(".example.com", 3);
        trie.seal();
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("foo.example.com"), Some(&2));
        assert_eq!(trie.search("a.b.example.com"), Some(&3));
        assert_eq!(trie.search("other.com"), None);
    }

    #[test]
    fn insert_overwrite_last_writer_wins_same_slot() {
        // `+.x` writes BOTH the Exact and the Dot slot of `x`, so `x` and
        // `+.x` collide on the Exact slot — under overwrite mode the
        // document-last key wins it.
        let mut trie = DomainTrie::new();
        trie.insert_overwrite("example.com", 1);
        trie.insert_overwrite("+.example.com", 2);
        assert_eq!(trie.search("example.com"), Some(&2));
        assert_eq!(trie.search("a.example.com"), Some(&2));

        let mut trie = DomainTrie::new();
        trie.insert_overwrite("+.example.com", 2);
        trie.insert_overwrite("example.com", 1);
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("a.example.com"), Some(&2));

        // `.x` and `+.x` collide on the Dot slot.
        let mut trie = DomainTrie::new();
        trie.insert_overwrite(".example.com", 1);
        trie.insert_overwrite("+.example.com", 2);
        assert_eq!(trie.search("a.example.com"), Some(&2));
        assert_eq!(trie.search("example.com"), Some(&2));
    }

    #[test]
    fn insert_overwrite_does_not_change_insert_semantics() {
        // Mixing modes: `insert` keeps first-wins even against a slot an
        // `insert_overwrite` wrote; `insert_overwrite` overwrites a slot an
        // `insert` wrote.
        let mut trie = DomainTrie::new();
        trie.insert_overwrite("example.com", 1);
        trie.insert("example.com", 2);
        assert_eq!(trie.search("example.com"), Some(&1));

        let mut trie = DomainTrie::new();
        trie.insert("example.com", 2);
        trie.insert_overwrite("example.com", 1);
        assert_eq!(trie.search("example.com"), Some(&1));
    }

    #[test]
    fn insert_overwrite_validates_and_lowercases_like_insert() {
        let mut trie = DomainTrie::new();
        assert!(!trie.insert_overwrite("", 1));
        assert!(!trie.insert_overwrite("+.", 1));
        assert!(!trie.insert_overwrite("*.", 1));
        assert!(!trie.insert_overwrite(".", 1));
        assert!(trie.is_empty());

        assert!(trie.insert_overwrite("Example.COM", 1));
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("EXAMPLE.COM"), Some(&1));
    }

    #[test]
    fn insert_overwrite_ignored_after_seal() {
        // Same convention as `insert`: a sealed trie silently ignores
        // further inserts — the doc comment on `insert_overwrite` pins it.
        let mut trie = DomainTrie::new();
        trie.insert("example.com", 1);
        trie.seal();
        trie.insert_overwrite("example.com", 2);
        trie.insert_overwrite("other.com", 3);
        assert_eq!(trie.search("example.com"), Some(&1));
        assert_eq!(trie.search("other.com"), None);
    }

    // -----------------------------------------------------------------------
    // Ported from Go mihomo component/trie/domain_test.go & domain_set_test.go
    // -----------------------------------------------------------------------

    #[test]
    fn mihomo_trie_basic() {
        let mut trie = DomainTrie::new();
        for d in ["example.com", "google.com", "localhost"] {
            assert!(trie.insert(d, 1));
        }
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert_eq!(trie.search("example.com"), Some(&1));
            assert!(!trie.insert("", 1));
            assert_eq!(trie.search(""), None);
            assert_eq!(trie.search("localhost"), Some(&1));
            assert_eq!(trie.search("www.google.com"), None);
        }
    }

    #[test]
    fn mihomo_trie_wildcard() {
        let mut trie = DomainTrie::new();
        let domains = [
            "*.example.com",
            "sub.*.example.com",
            "*.dev",
            ".org",
            ".example.net",
            ".apple.*",
            "+.foo.com",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "+.stun.*.*.*.*",
            "stun.l.google.com",
        ];
        for d in domains {
            assert!(trie.insert(d, 1), "should insert {d}");
        }
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert!(trie.search("sub.example.com").is_some());
            assert!(trie.search("sub.foo.example.com").is_some());
            assert!(trie.search("test.org").is_some());
            assert!(trie.search("test.example.net").is_some());
            assert!(trie.search("test.apple.com").is_some());
            assert!(trie.search("test.foo.com").is_some());
            assert!(trie.search("foo.com").is_some());
            assert!(trie.search("global.stun.website.com").is_some());
            assert!(trie.search("foo.sub.example.com").is_none());
            assert!(trie.search("foo.example.dev").is_none());
            assert!(trie.search("example.com").is_none());
        }
    }

    #[test]
    fn mihomo_trie_priority() {
        let mut trie = DomainTrie::new();
        let domains = [".dev", "example.dev", "*.example.dev", "test.example.dev"];
        for (idx, d) in domains.iter().enumerate() {
            assert!(trie.insert(d, idx + 1));
        }
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert_eq!(trie.search("test.dev"), Some(&1));
            assert_eq!(trie.search("foo.bar.dev"), Some(&1));
            assert_eq!(trie.search("example.dev"), Some(&2));
            assert_eq!(trie.search("foo.example.dev"), Some(&3));
            assert_eq!(trie.search("test.example.dev"), Some(&4));
        }
    }

    #[test]
    fn mihomo_trie_boundary() {
        let mut trie = DomainTrie::new();
        assert!(trie.insert("*.dev", 1));
        assert!(!trie.insert(".", 1));
        assert!(!trie.insert("..dev", 1));
        assert_eq!(trie.search("dev"), None);
        assert_eq!(trie.search(".dev"), None);
        trie.seal();
        assert_eq!(trie.search("dev"), None);
        assert_eq!(trie.search(".dev"), None);
    }

    #[test]
    fn mihomo_trie_wildcard_boundary() {
        let mut trie = DomainTrie::new();
        assert!(trie.insert("+.*", 1));
        assert!(trie.insert("stun.*.*.*", 1));
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert!(trie.search("example.com").is_some());
            assert!(trie.search("com").is_some());
        }
    }

    #[test]
    fn mihomo_trie_invalid_wildcard_placement() {
        let valid = [
            "+.example.com",
            "*.example.com",
            "+.*",
            "stun.*.*.*",
            "*",
            "a.*",
            "*.a",
        ];
        for d in valid {
            let mut trie = DomainTrie::new();
            assert!(trie.insert(d, 1), "should accept {d:?}");
        }

        let invalid = [
            "stun.+", "a.+.b", "a.+", "+", "+.+.com", "a*b.com", "*a.com", "a*.com",
        ];
        for d in invalid {
            let mut trie = DomainTrie::new();
            assert!(!trie.insert(d, 1), "should reject {d:?}");
        }
    }

    #[test]
    fn mihomo_trie_space() {
        let mut trie = DomainTrie::new();
        assert!(trie.insert("google.com", 1));
        assert!(!trie.insert(" google.com", 1));
        assert!(!trie.insert(" google.com ", 1));
        assert!(trie.insert("Mijia Cloud", 2));
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert_eq!(trie.search("google.com"), Some(&1));
            assert_eq!(trie.search(" google.com"), None);
            assert_eq!(trie.search("google.com "), None);
            assert_eq!(trie.search("Mijia Cloud"), Some(&2));
            assert_eq!(trie.search("mijia cloud"), Some(&2));
        }
    }

    #[test]
    fn mihomo_domain_set_wildcards_and_unicode() {
        let mut trie = DomainTrie::new();
        for d in [
            "*.*.*.baidu.com",
            "www.baidu.*",
            "stun.*.*",
            "*.*.qq.com",
            "test.*.baidu.com",
            "*.apple.com",
            "中文.example",
            "+.测试.cn",
            "Ä.example.org",
        ] {
            assert!(trie.insert(d, 1), "should insert {d}");
        }
        for sealed in [false, true] {
            if sealed {
                trie.seal();
            }
            assert!(trie.search("www.baidu.com").is_some());
            assert!(trie.search("test.test.baidu.com").is_some());
            assert!(trie.search("test.test.qq.com").is_some());
            assert!(trie.search("stun.ab.cd").is_some());
            assert!(trie.search("test.baidu.com").is_none());
            assert!(trie.search("www.google.com").is_none());
            assert!(trie.search("a.www.google.com").is_none());
            assert!(trie.search("test.qq.com").is_none());
            assert!(trie.search("test.test.test.qq.com").is_none());
            assert!(trie.search("中文.example").is_some());
            assert!(trie.search("www.测试.cn").is_some());
            assert!(trie.search("日本語.example").is_none());
            assert!(trie.search("Ä.example.org").is_some());
            assert!(trie.search("ä.example.org").is_some());
        }
    }
}
