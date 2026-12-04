//! Logical populations over physical records.
//!
//! A physical occurrence is a span in one source file. A logical population
//! is a group of physical records that a rule pack declares to be one work:
//! a standalone companion record (for example `aphorisms/APH-0004`) and the
//! copy embedded in a host record (`mascots/M-0004`). Grouping uses explicit
//! evidence only: a configured mapping, a frontmatter `parent`, or a
//! frontmatter relation of a configured kind. Equal text never groups
//! records by itself, and conflicting or duplicated evidence stays
//! ambiguous instead of being resolved by a guess.
//!
//! For a resolved population, the expected copy is the standalone record's
//! compared blocks. The host's embedded copy is located by aligning those
//! blocks with the blocks of the host's declared sections. The alignment
//! reports each block as exact, formatting-only different, text different,
//! missing from the embedded copy, or extra in it, with block-level source
//! locations on both sides. The contract is docs/populations.md.

const std = @import("std");
const util = @import("util.zig");
const catalog = @import("catalog.zig");
const inspect = @import("inspect.zig");
const indexes = @import("indexes.zig");
const rulepack = @import("rulepack.zig");

/// Largest standalone-blocks × host-blocks alignment table. A larger pair is
/// reported with copy `comparison_limit` and is not aligned.
pub const max_alignment_cells: u64 = 4_000_000;
/// Membership key block for "the whole record".
pub const whole_record: u32 = std.math.maxInt(u32);

pub const EvidenceKind = enum { mapping, parent, relation };

pub const Evidence = struct {
    kind: EvidenceKind,
    /// The host record id the evidence names.
    host_id: []const u8,
    /// Catalog index of the record that declares it; null for pack mappings.
    declared_by: ?u32 = null,
    /// Relation kind, for `relation` evidence.
    relation: ?[]const u8 = null,
};

pub const Status = enum { resolved, ambiguous, unresolved };

pub const Reason = enum {
    /// Evidence names more than one host id.
    conflicting_hosts,
    /// More than one standalone record carries the population's record id.
    duplicate_standalone_id,
    /// The host id resolves to more than one record.
    duplicate_host_id,
    /// The host id resolves to no inspectable record.
    missing_host,
    /// The host id resolves to a record outside the host collections.
    host_out_of_scope,
};

pub const Copy = enum { exact, formatting_differs, diverged, not_located, comparison_limit };

pub const Role = enum { standalone, embedded };

pub const Member = struct {
    role: Role,
    source: u32,
    /// Ascending block indexes of the member in its source. For a
    /// standalone member, the compared blocks; for an embedded member, the
    /// host blocks the alignment assigned to the copy.
    blocks: []const u32,
};

pub const DivergenceKind = enum { formatting_differs, text_differs, missing_from_embedded, extra_in_embedded };

pub const Divergence = struct {
    kind: DivergenceKind,
    /// Block index in the standalone record.
    standalone: ?u32 = null,
    /// Block index in the host record.
    embedded: ?u32 = null,
};

pub const Comparison = struct {
    copy: Copy,
    standalone_blocks: u32 = 0,
    exact: u32 = 0,
    formatting_differs: u32 = 0,
    text_differs: u32 = 0,
    missing_from_embedded: u32 = 0,
    extra_in_embedded: u32 = 0,
    /// Every non-exact block, in alignment order.
    divergences: []const Divergence = &.{},
};

pub const Population = struct {
    /// `<declaration id>:<standalone record id>`.
    id: []const u8,
    declaration: u32,
    standalone_id: []const u8,
    status: Status,
    reason: ?Reason = null,
    evidence: []const Evidence,
    /// Standalone members first (path order), then the embedded member.
    members: []const Member,
    /// Present for resolved populations.
    comparison: ?Comparison = null,
};

pub const Summary = struct {
    /// Inspectable records with an id in the standalone collections.
    standalone_records: u64 = 0,
    populations: u64 = 0,
    resolved: u64 = 0,
    ambiguous: u64 = 0,
    unresolved: u64 = 0,
    copies: std.EnumArray(Copy, u64) = .initFill(0),
    /// Mapping keys that name no standalone record, sorted.
    stale_mappings: []const []const u8 = &.{},
};

pub const MemberRef = struct { population: u32, role: Role };

pub const Index = struct {
    /// Sorted by id.
    list: []const Population = &.{},
    /// Parallel to `pack.populations`.
    summaries: []const Summary = &.{},
    /// `(source << 32) | block` to member refs in population order. Block
    /// `whole_record` holds standalone memberships.
    memberships: std.AutoHashMapUnmanaged(u64, []const MemberRef) = .empty,

    fn key(source: u32, block: u32) u64 {
        return (@as(u64, source) << 32) | block;
    }

    /// Memberships of one block of one source, in population order.
    pub fn membershipsOf(self: *const Index, gpa: std.mem.Allocator, source: u32, block: u32) ![]const MemberRef {
        const whole = self.memberships.get(key(source, whole_record)) orelse &.{};
        const own = self.memberships.get(key(source, block)) orelse &.{};
        if (whole.len == 0) return own;
        if (own.len == 0) return whole;
        const out = try std.mem.concat(gpa, MemberRef, &.{ whole, own });
        std.mem.sort(MemberRef, out, {}, struct {
            fn less(_: void, a: MemberRef, b: MemberRef) bool {
                return a.population < b.population;
            }
        }.less);
        return out;
    }
};

// ---------------------------------------------------------------------------
// Block keys and host regions
// ---------------------------------------------------------------------------

/// Original block bytes with `\r` removed and trailing spaces and tabs
/// trimmed from each line: the same normalization as exact passages.
fn strictKey(gpa: std.mem.Allocator, bytes: []const u8, span: inspect.Span) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, bytes[span.start..span.end], '\n');
    var first = true;
    while (it.next()) |line| {
        if (!first) try out.append(gpa, '\n');
        first = false;
        try out.appendSlice(gpa, std.mem.trimEnd(u8, line, " \t\r"));
    }
    return out.toOwnedSlice(gpa);
}

/// The strict key without emphasis markers (`*`, `_`) and with every
/// whitespace run collapsed to one space. Two blocks with equal loose keys
/// and different strict keys differ only in formatting.
fn looseKey(gpa: std.mem.Allocator, strict: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = try .initCapacity(gpa, strict.len);
    var pending_space = false;
    for (strict) |c| {
        switch (c) {
            '*', '_' => continue,
            ' ', '\t', '\n' => pending_space = out.items.len > 0,
            else => {
                if (pending_space) out.appendAssumeCapacity(' ');
                pending_space = false;
                out.appendAssumeCapacity(c);
            },
        }
    }
    return out.toOwnedSlice(gpa);
}

/// A heading title without a trailing `{#anchor ...}` attribute block.
pub fn normalizeTitle(title: []const u8) []const u8 {
    var t = std.mem.trimEnd(u8, title, " \t");
    if (t.len > 0 and t[t.len - 1] == '}') {
        if (std.mem.lastIndexOf(u8, t, "{#")) |open| t = std.mem.trimEnd(u8, t[0..open], " \t");
    }
    return t;
}

const Side = struct {
    blocks: []const u32,
    strict: []const []const u8,
    loose: []const []const u8,
    hashes: []const u64,
};

fn sideOf(gpa: std.mem.Allocator, bytes: []const u8, insp: *const inspect.Inspection, blocks: []const u32) !Side {
    const strict = try gpa.alloc([]const u8, blocks.len);
    const loose = try gpa.alloc([]const u8, blocks.len);
    const hashes = try gpa.alloc(u64, blocks.len);
    for (blocks, strict, loose, hashes) |b, *s, *l, *h| {
        s.* = try strictKey(gpa, bytes, insp.blocks[b].span);
        l.* = try looseKey(gpa, s.*);
        h.* = std.hash.Wyhash.hash(0, l.*);
    }
    return .{ .blocks = blocks, .strict = strict, .loose = loose, .hashes = hashes };
}

/// Every block of the standalone record whose kind the declaration compares.
fn standaloneBlocks(gpa: std.mem.Allocator, insp: *const inspect.Inspection, decl: *const rulepack.PopulationDecl) ![]const u32 {
    var out: std.ArrayList(u32) = .empty;
    for (insp.blocks, 0..) |blk, bi| {
        if (decl.blocks.contains(blk.kind)) try out.append(gpa, @intCast(bi));
    }
    return out.items;
}

/// Blocks of a host's embedded-copy regions. A heading whose normalized
/// title is a declared host section opens a region at its level (or keeps
/// one open). A later heading at the same or a higher level that is not a
/// declared section closes it. Declared section headings themselves are not
/// compared. With no declared sections the whole body is one region.
fn hostBlocks(gpa: std.mem.Allocator, insp: *const inspect.Inspection, decl: *const rulepack.PopulationDecl) ![]const u32 {
    var out: std.ArrayList(u32) = .empty;
    var open: ?u8 = null;
    for (insp.blocks, 0..) |blk, bi| {
        var container = false;
        if (blk.kind == .heading and blk.section != inspect.no_section and decl.host_sections.len > 0) {
            const sec = insp.sections[blk.section];
            if (rulepack.containsSorted(decl.host_sections, normalizeTitle(sec.title))) {
                container = true;
                open = if (open) |l| @min(l, sec.level) else sec.level;
            } else if (open) |l| {
                if (sec.level <= l) open = null;
            }
        }
        const in_region = decl.host_sections.len == 0 or open != null;
        if (in_region and !container and decl.blocks.contains(blk.kind)) try out.append(gpa, @intCast(bi));
    }
    return out.items;
}

// ---------------------------------------------------------------------------
// Expected-copy alignment
// ---------------------------------------------------------------------------

/// Longest common subsequence of loose keys, as ascending (standalone,
/// host) index pairs. Ties prefer advancing the standalone side, so the
/// result is deterministic. Null when the table would exceed the bound.
fn lcs(scratch: std.mem.Allocator, out_gpa: std.mem.Allocator, s: *const Side, h: *const Side) !?[]const [2]u32 {
    const n = s.blocks.len;
    const m = h.blocks.len;
    if (n == 0 or m == 0) return &.{};
    if (@as(u64, n) * @as(u64, m) > max_alignment_cells) return null;
    const w = m + 1;
    const d = try scratch.alloc(u32, (n + 1) * w);
    @memset(d, 0);
    var i = n;
    while (i > 0) {
        i -= 1;
        var j = m;
        while (j > 0) {
            j -= 1;
            d[i * w + j] = if (s.hashes[i] == h.hashes[j] and util.eql(s.loose[i], h.loose[j]))
                d[(i + 1) * w + j + 1] + 1
            else
                @max(d[(i + 1) * w + j], d[i * w + j + 1]);
        }
    }
    var pairs: std.ArrayList([2]u32) = .empty;
    i = 0;
    var j: usize = 0;
    while (i < n and j < m) {
        if (s.hashes[i] == h.hashes[j] and util.eql(s.loose[i], h.loose[j])) {
            try pairs.append(out_gpa, .{ @intCast(i), @intCast(j) });
            i += 1;
            j += 1;
        } else if (d[(i + 1) * w + j] >= d[i * w + j + 1]) i += 1 else j += 1;
    }
    return pairs.items;
}

const Aligned = struct { comparison: Comparison, embedded: []const u32 };

/// Classify an alignment. Matched pairs are exact or formatting-only.
/// Between two matched pairs, equal-sized unmatched runs pair up position
/// by position as text differences; otherwise standalone blocks are
/// missing and host blocks are extra. Unmatched standalone blocks before
/// the first or after the last match are missing; host blocks there are
/// outside the embedded copy and are not reported.
fn classify(gpa: std.mem.Allocator, s: *const Side, h: *const Side, pairs: []const [2]u32) !Aligned {
    var c: Comparison = .{ .copy = .exact, .standalone_blocks = @intCast(s.blocks.len) };
    if (pairs.len == 0) {
        c.copy = .not_located;
        c.missing_from_embedded = c.standalone_blocks;
        const divs = try gpa.alloc(Divergence, s.blocks.len);
        for (s.blocks, divs) |b, *dv| dv.* = .{ .kind = .missing_from_embedded, .standalone = b };
        c.divergences = divs;
        return .{ .comparison = c, .embedded = &.{} };
    }
    var divs: std.ArrayList(Divergence) = .empty;
    var embedded: std.ArrayList(u32) = .empty;
    var cs: u32 = 0;
    var ch: ?u32 = null;
    for (0..pairs.len + 1) |k| {
        const anchor: ?[2]u32 = if (k < pairs.len) pairs[k] else null;
        const s_end: u32 = if (anchor) |a| a[0] else @intCast(s.blocks.len);
        if (ch != null and anchor != null) {
            const h_end = anchor.?[1];
            const gs = s_end - cs;
            const gh = h_end - ch.?;
            if (gs == gh) {
                for (0..gs) |off| {
                    try divs.append(gpa, .{ .kind = .text_differs, .standalone = s.blocks[cs + off], .embedded = h.blocks[ch.? + off] });
                    try embedded.append(gpa, h.blocks[ch.? + off]);
                }
                c.text_differs += gs;
            } else {
                for (cs..s_end) |si| try divs.append(gpa, .{ .kind = .missing_from_embedded, .standalone = s.blocks[si] });
                for (ch.?..h_end) |hi| {
                    try divs.append(gpa, .{ .kind = .extra_in_embedded, .embedded = h.blocks[hi] });
                    try embedded.append(gpa, h.blocks[hi]);
                }
                c.missing_from_embedded += gs;
                c.extra_in_embedded += gh;
            }
        } else {
            for (cs..s_end) |si| try divs.append(gpa, .{ .kind = .missing_from_embedded, .standalone = s.blocks[si] });
            c.missing_from_embedded += s_end - cs;
        }
        if (anchor) |a| {
            if (util.eql(s.strict[a[0]], h.strict[a[1]])) {
                c.exact += 1;
            } else {
                c.formatting_differs += 1;
                try divs.append(gpa, .{ .kind = .formatting_differs, .standalone = s.blocks[a[0]], .embedded = h.blocks[a[1]] });
            }
            try embedded.append(gpa, h.blocks[a[1]]);
            cs = a[0] + 1;
            ch = a[1] + 1;
        }
    }
    c.copy = if (c.text_differs + c.missing_from_embedded + c.extra_in_embedded > 0) .diverged else if (c.formatting_differs > 0) .formatting_differs else .exact;
    c.divergences = divs.items;
    return .{ .comparison = c, .embedded = embedded.items };
}

// ---------------------------------------------------------------------------
// Evidence resolution
// ---------------------------------------------------------------------------

const IdIndex = std.StringHashMapUnmanaged(std.ArrayList(u32));

const Resolver = struct {
    gpa: std.mem.Allocator,
    scratch: *std.heap.ArenaAllocator,
    cat: *const catalog.Catalog,
    sources: []const indexes.SourceIndex,
    by_id: IdIndex,

    fn hits(self: *const Resolver, id: []const u8) []const u32 {
        return if (self.by_id.get(id)) |l| l.items else &.{};
    }

    fn namesHost(self: *const Resolver, decl: *const rulepack.PopulationDecl, id: []const u8) bool {
        for (self.hits(id)) |ei| {
            if (decl.isHostCollection(self.cat.entries[ei].collection)) return true;
        }
        return false;
    }

    fn compare(self: *Resolver, decl: *const rulepack.PopulationDecl, standalone: u32, host: u32) !Aligned {
        const s_insp = &self.sources[standalone].inspection.?;
        const h_insp = &self.sources[host].inspection.?;
        const s = try sideOf(self.gpa, self.cat.entries[standalone].bytes, s_insp, try standaloneBlocks(self.gpa, s_insp, decl));
        const h = try sideOf(self.gpa, self.cat.entries[host].bytes, h_insp, try hostBlocks(self.gpa, h_insp, decl));
        defer _ = self.scratch.reset(.retain_capacity);
        const pairs = try lcs(self.scratch.allocator(), self.gpa, &s, &h) orelse {
            return .{ .comparison = .{ .copy = .comparison_limit, .standalone_blocks = @intCast(s.blocks.len) }, .embedded = &.{} };
        };
        return classify(self.gpa, &s, &h, pairs);
    }

    fn population(self: *Resolver, decl: *const rulepack.PopulationDecl, di: usize, id: []const u8, standalone: []const u32, evidence: []const Evidence) !Population {
        var pop: Population = .{
            .id = try std.fmt.allocPrint(self.gpa, "{s}:{s}", .{ decl.id, id }),
            .declaration = @intCast(di),
            .standalone_id = id,
            .status = .resolved,
            .evidence = evidence,
            .members = &.{},
        };
        var members: std.ArrayList(Member) = .empty;
        for (standalone) |si| {
            const insp = &self.sources[si].inspection.?;
            try members.append(self.gpa, .{ .role = .standalone, .source = si, .blocks = try standaloneBlocks(self.gpa, insp, decl) });
        }
        pop.members = members.items;

        // One host id, named by every piece of evidence, or the population
        // is ambiguous. Nothing here ranks one claim over another.
        const host_id = evidence[0].host_id;
        for (evidence[1..]) |e| {
            if (!util.eql(e.host_id, host_id)) {
                pop.status = .ambiguous;
                pop.reason = .conflicting_hosts;
                return pop;
            }
        }
        if (standalone.len > 1) {
            pop.status = .ambiguous;
            pop.reason = .duplicate_standalone_id;
            return pop;
        }
        const host_hits = self.hits(host_id);
        if (host_hits.len == 0) {
            pop.status = .unresolved;
            pop.reason = .missing_host;
            return pop;
        }
        if (host_hits.len > 1) {
            pop.status = .ambiguous;
            pop.reason = .duplicate_host_id;
            return pop;
        }
        const host = host_hits[0];
        if (!decl.isHostCollection(self.cat.entries[host].collection)) {
            pop.status = .unresolved;
            pop.reason = .host_out_of_scope;
            return pop;
        }
        const aligned = try self.compare(decl, standalone[0], host);
        pop.comparison = aligned.comparison;
        if (aligned.embedded.len > 0) {
            try members.append(self.gpa, .{ .role = .embedded, .source = host, .blocks = aligned.embedded });
            pop.members = members.items;
        }
        return pop;
    }
};

fn lessPopulation(_: void, a: Population, b: Population) bool {
    return std.mem.order(u8, a.id, b.id) == .lt;
}

/// Resolve every declaration against the catalog. Only inspectable sources
/// with a record id take part.
pub fn build(gpa: std.mem.Allocator, cat: *const catalog.Catalog, sources: []const indexes.SourceIndex, decls: []const rulepack.PopulationDecl) !Index {
    if (decls.len == 0) return .{};
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    var r: Resolver = .{ .gpa = gpa, .scratch = &scratch, .cat = cat, .sources = sources, .by_id = .empty };
    for (cat.entries, sources, 0..) |e, src, ei| {
        const id = e.id orelse continue;
        if (src.inspection == null) continue;
        const gop = try r.by_id.getOrPut(gpa, id);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(gpa, @intCast(ei));
    }

    var list: std.ArrayList(Population) = .empty;
    const summaries = try gpa.alloc(Summary, decls.len);
    for (decls, summaries, 0..) |*decl, *sum, di| {
        sum.* = .{};
        // Relations that host records declare toward a standalone id.
        var reverse: std.StringHashMapUnmanaged(std.ArrayList(Evidence)) = .empty;
        if (decl.relation_kinds.len > 0) {
            for (cat.entries, sources, 0..) |e, src, ei| {
                const id = e.id orelse continue;
                if (src.inspection == null or !decl.isHostCollection(e.collection)) continue;
                for (e.relations) |rel| {
                    if (!decl.countsRelation(rel.kind)) continue;
                    const gop = try reverse.getOrPut(gpa, rel.target);
                    if (!gop.found_existing) gop.value_ptr.* = .empty;
                    try gop.value_ptr.append(gpa, .{ .kind = .relation, .host_id = id, .declared_by = @intCast(ei), .relation = rel.kind });
                }
            }
        }
        // Standalone records grouped by record id, in path order.
        var groups: std.StringArrayHashMapUnmanaged(std.ArrayList(u32)) = .empty;
        for (cat.entries, sources, 0..) |e, src, ei| {
            const id = e.id orelse continue;
            if (src.inspection == null or !decl.isStandaloneCollection(e.collection)) continue;
            sum.standalone_records += 1;
            const gop = try groups.getOrPut(gpa, id);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(gpa, @intCast(ei));
        }
        for (groups.keys(), groups.values()) |id, members| {
            var evidence: std.ArrayList(Evidence) = .empty;
            if (decl.mappedHost(id)) |host| try evidence.append(gpa, .{ .kind = .mapping, .host_id = host });
            for (members.items) |si| {
                const e = cat.entries[si];
                if (decl.parent) if (e.parent) |p| {
                    if (!util.eql(p, e.collection) and r.namesHost(decl, p)) try evidence.append(gpa, .{ .kind = .parent, .host_id = p, .declared_by = si });
                };
                for (e.relations) |rel| {
                    if (decl.countsRelation(rel.kind) and r.namesHost(decl, rel.target))
                        try evidence.append(gpa, .{ .kind = .relation, .host_id = rel.target, .declared_by = si, .relation = rel.kind });
                }
            }
            if (reverse.get(id)) |rev| try evidence.appendSlice(gpa, rev.items);
            // No explicit evidence: the record is not grouped with anything,
            // whatever text it shares with other records.
            if (evidence.items.len == 0) continue;
            const pop = try r.population(decl, di, id, members.items, evidence.items);
            sum.populations += 1;
            switch (pop.status) {
                .resolved => {
                    sum.resolved += 1;
                    sum.copies.getPtr(pop.comparison.?.copy).* += 1;
                },
                .ambiguous => sum.ambiguous += 1,
                .unresolved => sum.unresolved += 1,
            }
            try list.append(gpa, pop);
        }
        var stale: std.ArrayList([]const u8) = .empty;
        for (decl.mappings) |m| {
            if (!groups.contains(m.standalone)) try stale.append(gpa, m.standalone);
        }
        sum.stale_mappings = stale.items;
    }
    std.mem.sort(Population, list.items, {}, lessPopulation);

    var refs: std.AutoHashMapUnmanaged(u64, std.ArrayList(MemberRef)) = .empty;
    for (list.items, 0..) |pop, pi| {
        for (pop.members) |m| {
            if (m.role == .standalone) {
                try appendRef(gpa, &refs, Index.key(m.source, whole_record), .{ .population = @intCast(pi), .role = .standalone });
            } else for (m.blocks) |b| try appendRef(gpa, &refs, Index.key(m.source, b), .{ .population = @intCast(pi), .role = .embedded });
        }
    }
    var index: Index = .{ .list = list.items, .summaries = summaries };
    var it = refs.iterator();
    while (it.next()) |kv| try index.memberships.put(gpa, kv.key_ptr.*, kv.value_ptr.items);
    return index;
}

fn appendRef(gpa: std.mem.Allocator, refs: *std.AutoHashMapUnmanaged(u64, std.ArrayList(MemberRef)), k: u64, ref: MemberRef) !void {
    const gop = try refs.getOrPut(gpa, k);
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    try gop.value_ptr.append(gpa, ref);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "loose keys drop emphasis and collapse whitespace" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("Form 88-B processed before smoke.", try looseKey(a, "Form 88-B processed *before  smoke*."));
    try std.testing.expectEqualStrings("one two", try looseKey(a, "one\n  two"));
    try std.testing.expectEqualStrings("Haikus", normalizeTitle("Haikus {#haikus-2}"));
    try std.testing.expectEqualStrings("Plain", normalizeTitle("Plain "));
}

fn sideFromKeys(a: std.mem.Allocator, keys: []const []const u8) !Side {
    const blocks = try a.alloc(u32, keys.len);
    const loose = try a.alloc([]const u8, keys.len);
    const hashes = try a.alloc(u64, keys.len);
    for (keys, 0..) |k, i| {
        blocks[i] = @intCast(i * 2);
        loose[i] = try looseKey(a, k);
        hashes[i] = std.hash.Wyhash.hash(0, loose[i]);
    }
    return .{ .blocks = blocks, .strict = keys, .loose = loose, .hashes = hashes };
}

fn alignKeys(a: std.mem.Allocator, s_keys: []const []const u8, h_keys: []const []const u8) !Aligned {
    const s = try sideFromKeys(a, s_keys);
    const h = try sideFromKeys(a, h_keys);
    return classify(a, &s, &h, (try lcs(a, a, &s, &h)).?);
}

test "alignment classifies exact, formatting, text, missing, and extra blocks" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const exact = try alignKeys(a, &.{ "A", "B" }, &.{ "other", "A", "B", "next" });
    try std.testing.expectEqual(Copy.exact, exact.comparison.copy);
    try std.testing.expectEqualSlices(u32, &.{ 2, 4 }, exact.embedded);

    const fmt = try alignKeys(a, &.{ "A *b*", "C" }, &.{ "A b", "C" });
    try std.testing.expectEqual(Copy.formatting_differs, fmt.comparison.copy);
    try std.testing.expectEqual(DivergenceKind.formatting_differs, fmt.comparison.divergences[0].kind);

    // An equal-sized interior run pairs as a text difference.
    const text = try alignKeys(a, &.{ "A", "throtling", "C" }, &.{ "A", "throttling", "C" });
    try std.testing.expectEqual(Copy.diverged, text.comparison.copy);
    try std.testing.expectEqual(@as(u32, 1), text.comparison.text_differs);
    try std.testing.expectEqual(@as(?u32, 2), text.comparison.divergences[0].standalone);
    try std.testing.expectEqual(@as(?u32, 2), text.comparison.divergences[0].embedded);

    // Unequal interior runs are missing and extra; trailing standalone
    // blocks are missing; host blocks outside the copy are not reported.
    const gaps = try alignKeys(a, &.{ "A", "x", "y", "C", "tail" }, &.{ "before", "A", "z", "C", "after" });
    try std.testing.expectEqual(@as(u32, 3), gaps.comparison.missing_from_embedded);
    try std.testing.expectEqual(@as(u32, 1), gaps.comparison.extra_in_embedded);
    try std.testing.expectEqualSlices(u32, &.{ 2, 4, 6 }, gaps.embedded);

    const none = try alignKeys(a, &.{"A"}, &.{"B"});
    try std.testing.expectEqual(Copy.not_located, none.comparison.copy);
    try std.testing.expectEqual(@as(usize, 0), none.embedded.len);
}

test "host regions follow declared section headings, not the heading tree" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The Filed mascot layout: a `## Haikus` heading nested under a `###`
    // companion heading inside `## Haiku Log`.
    const src = "# M\n\nBio.\n\n## Haiku Log\n\n### Boily {#boily-3}\n\n## Haikus\n\nVerse one\n\n### Velv\n\n## Haikus {#haikus-2}\n\nVerse two\n\n## Limerick Log\n\nLimerick\n";
    const insp = try inspect.inspect(a, src, 0);
    const decl: rulepack.PopulationDecl = .{ .id = "d", .standalone_collections = &.{"haikus"}, .host_collections = &.{"mascots"}, .host_sections = &.{ "Haiku Log", "Haikus" }, .parent = true };
    const blocks = try hostBlocks(a, &insp, &decl);
    try std.testing.expectEqual(@as(usize, 2), blocks.len);
    try std.testing.expectEqualStrings("Verse one", src[insp.blocks[blocks[0]].span.start..insp.blocks[blocks[0]].span.end]);
    try std.testing.expectEqualStrings("Verse two", src[insp.blocks[blocks[1]].span.start..insp.blocks[blocks[1]].span.end]);
}
