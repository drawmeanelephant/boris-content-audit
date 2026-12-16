//! Native generic audit modules and the in-memory finding model.
//!
//! Every module reads only shared indexes (see `indexes.zig`) and its rule's
//! closed parameters, and produces findings in a deterministic order:
//! grouping uses hash maps, but nothing is ever emitted in map order.
//! Occurrences are always in (source path, byte offset) order, because
//! catalog entries are path-sorted and each source is scanned front to back.

const std = @import("std");
const util = @import("util.zig");
const catalog = @import("catalog.zig");
const inspect = @import("inspect.zig");
const indexes = @import("indexes.zig");
const rulepack = @import("rulepack.zig");
const run_cost = @import("run_cost.zig");
const populations = @import("populations.zig");

/// Occurrence locations kept per finding. Counts stay exact; the kept list
/// is the first `max_occurrences_per_finding` in path/offset order.
pub const max_occurrences_per_finding: usize = 500;
/// Outline headings fingerprinted per record. A record with more headings
/// in the selected levels is not fingerprinted.
pub const max_outline_headings: usize = 256;
/// Findings kept per rule, after the module's deterministic ordering.
pub const max_findings_per_rule: usize = 5_000;

pub const Occurrence = struct {
    /// Index into `catalog.entries`.
    source: u32,
    /// Index into that source's inspection blocks.
    block: u32,
    /// Absolute byte span `[start, end)` in the original file.
    start: u32,
    end: u32,
    line_start: u32,
    line_end: u32,
    /// 1-based byte column of `start` within its line.
    column: u32,
};

pub const SubjectKind = enum { passage, sentence, literal, character, population, outline, phrase, placeholder, passage_pair, link_target, feature };

pub const Measurement = struct { name: []const u8, value: u64 };

pub const CollectionStats = struct {
    collection: []const u8,
    occurrences: u64 = 0,
    records: u64 = 0,
    /// Bytes of in-scope blocks in this collection: the rate denominator.
    inspected_bytes: u64 = 0,
};

/// Per-collection aggregation. Top-level pages (collection "") interleave
/// with other collections in path order, so rows are keyed, not contiguous.
const CollectionTable = struct {
    index: std.StringHashMapUnmanaged(usize) = .empty,
    rows: std.ArrayList(CollectionStats) = .empty,

    fn get(self: *CollectionTable, gpa: std.mem.Allocator, name: []const u8) !*CollectionStats {
        const gop = try self.index.getOrPut(gpa, name);
        if (!gop.found_existing) {
            gop.value_ptr.* = self.rows.items.len;
            try self.rows.append(gpa, .{ .collection = name });
        }
        return &self.rows.items[gop.value_ptr.*];
    }

    fn find(self: *const CollectionTable, name: []const u8) ?CollectionStats {
        return if (self.index.get(name)) |i| self.rows.items[i] else null;
    }

    /// Rows sorted by collection name (bytes).
    fn sorted(self: *const CollectionTable, gpa: std.mem.Allocator) ![]CollectionStats {
        const out = try gpa.dupe(CollectionStats, self.rows.items);
        std.mem.sort(CollectionStats, out, {}, struct {
            fn less(_: void, a: CollectionStats, b: CollectionStats) bool {
                return std.mem.order(u8, a.collection, b.collection) == .lt;
            }
        }.less);
        return out;
    }
};

pub const Finding = struct {
    subject_kind: SubjectKind,
    /// The repeated text (normalized key), literal, or character.
    subject: []const u8,
    occurrence_count: u64,
    record_count: u64,
    measurements: []const Measurement,
    by_collection: []const CollectionStats = &.{},
    occurrences: []const Occurrence,
    /// Population findings: index into `indexes.populations.list`.
    population: ?u32 = null,
    /// Near-duplicate findings: the spans of each passage that the other
    /// shares, at most `max_listed_matches`, and their exact count.
    matches: []const Match = &.{},
    match_count: u64 = 0,
};

/// A run of words in one side of a passage pair that is covered by
/// shingles the other side also has.
pub const Match = struct {
    /// 0 for the first passage of the subject, 1 for the second.
    side: u1,
    span: Occurrence,
    words: u32,
};

/// A module bound that removed evidence: which bound and how much it
/// removed, in the bound's own unit. Emitted as `rules[].limits_reached`.
pub const Limit = struct { bound: []const u8, count: u64 };

pub const RuleResult = struct {
    findings: []const Finding,
    /// Module-specific bounds reached, in a fixed order; zero counts are
    /// omitted.
    limits: []const Limit = &.{},
    /// Findings that met the thresholds before `max_findings_per_rule`.
    candidates: u64,
    /// Catalog entries the rule's scope exclusions removed.
    excluded_sources: u64 = 0,
    /// Exclusion entries that matched no catalog entry: paths, then records.
    stale_exclusions: []const []const u8 = &.{},
};

/// Read-only inputs every module receives.
pub const Context = struct {
    gpa: std.mem.Allocator,
    cat: *const catalog.Catalog,
    idx: *const indexes.Indexes,
    /// Per rule: catalog entries removed by the rule's scope exclusions.
    excluded: []const bool = &.{},

    fn inScope(self: *const Context, scope: *const rulepack.Scope, source: usize, block: u32) bool {
        if (self.excluded.len > 0 and self.excluded[source]) return false;
        const insp = self.idx.sources[source].inspection orelse return false;
        return scope.blocks.contains(insp.blocks[block].kind) and scope.includesCollection(self.cat.entries[source].collection);
    }
};

pub fn runRule(ctx: *const Context, rule: *const rulepack.Rule) !RuleResult {
    return switch (rule.params) {
        .exact_duplicate_passages => |p| exactDuplicatePassages(ctx, &rule.scope, p),
        .repeated_sentences => |p| repeatedSentences(ctx, &rule.scope, p),
        .literal_inventory => |p| literalInventory(ctx, &rule.scope, p),
        .punctuation_inventory => |p| punctuationInventory(ctx, &rule.scope, p),
        .companion_copies => |p| companionCopies(ctx, &rule.scope, p),
        .section_fingerprints => |p| sectionFingerprints(ctx, &rule.scope, p),
        .phrase_frequency => |p| phraseFrequency(ctx, &rule.scope, p),
        .placeholder_literals => |p| placeholderLiterals(ctx, &rule.scope, p),
        .near_duplicate_passages => |p| nearDuplicatePassages(ctx, &rule.scope, p),
        .link_inventory => |p| linkInventory(ctx, &rule.scope, p),
        .formatting_composition => |p| formattingComposition(ctx, &rule.scope, p),
    };
}

// ---------------------------------------------------------------------------
// Repetition groups (passages and sentences)
// ---------------------------------------------------------------------------

/// Counts the distinct collections of occurrences that arrive in catalog
/// (path) order in O(1) space. Paths under one collection directory are
/// contiguous in byte order, so a named collection is new exactly when it
/// differs from the previous named one; top-level pages (collection "")
/// interleave and count once.
const CollectionCounter = struct {
    last_named: ?[]const u8 = null,
    named: u64 = 0,
    top_level: bool = false,

    fn see(self: *CollectionCounter, collection: []const u8) void {
        if (collection.len == 0) {
            self.top_level = true;
        } else if (self.last_named == null or !util.eql(self.last_named.?, collection)) {
            self.named += 1;
            self.last_named = collection;
        }
    }

    fn count(self: CollectionCounter) u64 {
        return self.named + @intFromBool(self.top_level);
    }
};

const Group = struct {
    key: []const u8,
    /// The first `max_occurrences_per_finding` occurrences: the listed
    /// ones. Later occurrences only update the counts, so memory stays
    /// bounded by the number of groups, not by occurrence fanout.
    occurrences: std.ArrayList(Occurrence) = .empty,
    count: u64 = 0,
    records: u64 = 0,
    collections: CollectionCounter = .{},
    last_source: u32 = std.math.maxInt(u32),
    /// Words (sentences) or lines (passages) of the first occurrence.
    size: u32 = 0,
};

const Groups = struct {
    map: std.StringHashMapUnmanaged(usize) = .empty,
    list: std.ArrayList(Group) = .empty,

    fn add(self: *Groups, ctx: *const Context, key: []const u8, size: u32, occ: Occurrence) !void {
        const gpa = ctx.gpa;
        const gop = try self.map.getOrPut(gpa, key);
        if (!gop.found_existing) {
            gop.value_ptr.* = self.list.items.len;
            try self.list.append(gpa, .{ .key = key, .size = size });
        }
        const g = &self.list.items[gop.value_ptr.*];
        if (g.last_source != occ.source) {
            g.records += 1;
            g.last_source = occ.source;
            g.collections.see(ctx.cat.entries[occ.source].collection);
        }
        g.count += 1;
        if (g.occurrences.items.len < max_occurrences_per_finding) try g.occurrences.append(gpa, occ);
    }

    /// Keep groups meeting the thresholds, ordered by records desc,
    /// occurrences desc, then key bytes asc.
    fn finish(self: *Groups, ctx: *const Context, kind: SubjectKind, size_name: []const u8, min_occurrences: u64, min_records: u64) !RuleResult {
        var kept: std.ArrayList(*Group) = .empty;
        for (self.list.items) |*g| {
            if (g.count >= min_occurrences and g.records >= min_records) try kept.append(ctx.gpa, g);
        }
        std.mem.sort(*Group, kept.items, {}, struct {
            fn less(_: void, a: *Group, b: *Group) bool {
                if (a.records != b.records) return a.records > b.records;
                if (a.count != b.count) return a.count > b.count;
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.less);
        const n = @min(kept.items.len, max_findings_per_rule);
        const findings = try ctx.gpa.alloc(Finding, n);
        for (kept.items[0..n], findings) |g, *f| {
            const all = [_]Measurement{
                .{ .name = "occurrences", .value = g.count },
                .{ .name = "records", .value = g.records },
                .{ .name = "collections", .value = g.collections.count() },
                .{ .name = size_name, .value = g.size },
                .{ .name = "bytes", .value = g.key.len },
            };
            // An empty size name leaves the size out.
            const measurements = if (size_name.len == 0)
                try std.mem.concat(ctx.gpa, Measurement, &.{ all[0..3], all[4..] })
            else
                try ctx.gpa.dupe(Measurement, &all);
            f.* = .{
                .subject_kind = kind,
                .subject = g.key,
                .occurrence_count = g.count,
                .record_count = g.records,
                .measurements = measurements,
                .occurrences = g.occurrences.items,
            };
        }
        return .{ .findings = findings, .candidates = kept.items.len };
    }
};

fn exactDuplicatePassages(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.ExactDuplicatePassages) !RuleResult {
    var groups: Groups = .{};
    for (ctx.idx.sources, 0..) |src, si| {
        const insp = src.inspection orelse continue;
        for (src.passages) |passage| {
            if (passage.line_count < p.min_lines or !ctx.inScope(scope, si, passage.block)) continue;
            const span = insp.blocks[passage.block].span;
            try groups.add(ctx, passage.key, passage.line_count, .{
                .source = @intCast(si),
                .block = passage.block,
                .start = span.start,
                .end = span.end,
                .line_start = span.line_start,
                .line_end = span.line_end,
                .column = columnOf(ctx.cat.entries[si].bytes, span.start),
            });
        }
    }
    return groups.finish(ctx, .passage, "lines", 2, p.min_records);
}

fn columnOf(bytes: []const u8, offset: u32) u32 {
    const line_start = if (std.mem.lastIndexOfScalar(u8, bytes[0..offset], '\n')) |nl| nl + 1 else 0;
    return @intCast(offset - line_start + 1);
}

/// Apply a rule's normalization to an indexed sentence key: drop emphasis
/// markers (`*`, `_`) and re-collapse spaces, and/or fold ASCII case.
fn normalizeSentence(gpa: std.mem.Allocator, key: []const u8, p: rulepack.RepeatedSentences) ![]const u8 {
    const strip = p.ignore_emphasis and (std.mem.indexOfAny(u8, key, "*_") != null);
    if (!strip and p.case_sensitive) return key;
    var out: std.ArrayList(u8) = try .initCapacity(gpa, key.len);
    for (key) |c| {
        if (strip and (c == '*' or c == '_')) continue;
        if (c == ' ' and (out.items.len == 0 or out.items[out.items.len - 1] == ' ')) continue;
        out.appendAssumeCapacity(if (p.case_sensitive) c else std.ascii.toLower(c));
    }
    if (out.items.len > 0 and out.items[out.items.len - 1] == ' ') out.items.len -= 1;
    return out.toOwnedSlice(gpa);
}

fn repeatedSentences(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.RepeatedSentences) !RuleResult {
    var groups: Groups = .{};
    for (ctx.idx.sources, 0..) |src, si| {
        for (src.sentences) |s| {
            if (s.words < p.min_words or (p.position == .block_final and !s.block_final) or !ctx.inScope(scope, si, s.block)) continue;
            const key = try normalizeSentence(ctx.gpa, s.key, p);
            if (key.len == 0) continue;
            try groups.add(ctx, key, s.words, .{
                .source = @intCast(si),
                .block = s.block,
                .start = s.start,
                .end = s.end,
                .line_start = s.line_start,
                .line_end = s.line_end,
                .column = s.column,
            });
        }
    }
    return groups.finish(ctx, .sentence, "words", p.min_occurrences, p.min_records);
}

// ---------------------------------------------------------------------------
// Inventories (literals and punctuation)
// ---------------------------------------------------------------------------

/// Word characters for whole-word matching: ASCII letters, digits, `_`, and
/// non-ASCII scalars outside the Latin-1 punctuation, general punctuation
/// through miscellaneous symbols, CJK punctuation, and fullwidth ASCII
/// punctuation ranges. So `contained—nothing` has a word boundary at the
/// em dash.
const isWordScalar = indexes.isWordScalar;

fn scalarAt(s: []const u8, i: usize) u21 {
    const len = std.unicode.utf8ByteSequenceLength(s[i]) catch return s[i];
    if (i + len > s.len) return s[i];
    return std.unicode.utf8Decode(s[i .. i + len]) catch s[i];
}

fn wordBefore(s: []const u8, lo: usize, i: usize) bool {
    if (i <= lo) return false;
    var j = i - 1;
    while (j > lo and (s[j] & 0xC0) == 0x80 and i - j < 4) j -= 1;
    return isWordScalar(scalarAt(s, j));
}

fn wordAt(s: []const u8, i: usize, hi: usize) bool {
    return i < hi and isWordScalar(scalarAt(s, i));
}

const Tally = struct {
    occurrences: std.ArrayList(Occurrence) = .empty,
    count: u64 = 0,
    records: u64 = 0,
    last_source: u32 = std.math.maxInt(u32),
    by_collection: CollectionTable = .{},

    fn record(self: *Tally, gpa: std.mem.Allocator, collection: []const u8, occ: Occurrence) !void {
        self.count += 1;
        if (self.occurrences.items.len < max_occurrences_per_finding) try self.occurrences.append(gpa, occ);
        const new_source = self.last_source != occ.source;
        if (new_source) {
            self.records += 1;
            self.last_source = occ.source;
        }
        const c = try self.by_collection.get(gpa, collection);
        c.occurrences += 1;
        if (new_source) c.records += 1;
    }
};

/// Scan every in-scope block of the content mask. At each byte, only the
/// needles the matcher dispatches on that byte are tried. Lines and columns
/// are tracked incrementally, and in-scope bytes are summed per collection.
fn scanMask(ctx: *const Context, scope: *const rulepack.Scope, matcher: anytype, tallies: []Tally, scanned: *CollectionTable) !void {
    for (ctx.idx.sources, 0..) |src, si| {
        const insp = src.inspection orelse continue;
        const collection = ctx.cat.entries[si].collection;
        for (insp.blocks, 0..) |blk, bi| {
            if (!ctx.inScope(scope, si, @intCast(bi))) continue;
            (try scanned.get(ctx.gpa, collection)).inspected_bytes += blk.span.end - blk.span.start;
            var line = blk.span.line_start;
            var line_start: usize = blk.span.start;
            var i: usize = blk.span.start;
            while (i < blk.span.end) : (i += 1) {
                const c = src.mask[i];
                if (c == '\n') {
                    line += 1;
                    line_start = i + 1;
                    continue;
                }
                for (matcher.candidates(c)) |ni| {
                    const len = matcher.matchLen(src.mask, ni, i, blk.span.start, blk.span.end) orelse continue;
                    try tallies[ni].record(ctx.gpa, collection, .{
                        .source = @intCast(si),
                        .block = @intCast(bi),
                        .start = @intCast(i),
                        .end = @intCast(i + len),
                        .line_start = line,
                        .line_end = line,
                        .column = @intCast(i - line_start + 1),
                    });
                }
            }
        }
    }
}

/// First-byte dispatch table: needle indexes whose first (case-folded) byte
/// is the key, so each mask byte is compared only with plausible needles.
const Dispatch = struct {
    table: [256][]const u16,

    fn init(gpa: std.mem.Allocator, needles: []const []const u8, fold: bool) !Dispatch {
        var lists: [256]std.ArrayList(u16) = @splat(.empty);
        for (needles, 0..) |n, i| {
            const b = if (fold) std.ascii.toLower(n[0]) else n[0];
            try lists[b].append(gpa, @intCast(i));
            if (fold and std.ascii.toUpper(n[0]) != b) try lists[std.ascii.toUpper(n[0])].append(gpa, @intCast(i));
        }
        var d: Dispatch = undefined;
        for (&d.table, &lists) |*t, *l| t.* = try l.toOwnedSlice(gpa);
        return d;
    }
};

const LiteralMatcher = struct {
    dispatch: Dispatch,
    literals: []const []const u8,
    p: rulepack.LiteralInventory,

    fn candidates(self: *const LiteralMatcher, c: u8) []const u16 {
        return self.dispatch.table[c];
    }

    fn matchLen(self: *const LiteralMatcher, mask: []const u8, ni: u16, i: usize, lo: usize, hi: usize) ?usize {
        const lit = self.literals[ni];
        if (i + lit.len > hi) return null;
        const window = mask[i .. i + lit.len];
        if (!(if (self.p.case_sensitive) util.eql(window, lit) else std.ascii.eqlIgnoreCase(window, lit))) return null;
        if (self.p.whole_word and (wordBefore(mask, lo, i) or wordAt(mask, i + lit.len, hi))) return null;
        return lit.len;
    }
};

const CharacterMatcher = struct {
    dispatch: Dispatch,
    characters: []const []const u8,

    fn candidates(self: *const CharacterMatcher, c: u8) []const u16 {
        return self.dispatch.table[c];
    }

    fn matchLen(self: *const CharacterMatcher, mask: []const u8, ni: u16, i: usize, lo: usize, hi: usize) ?usize {
        _ = lo;
        const ch = self.characters[ni];
        if (i + ch.len > hi or !util.eql(mask[i .. i + ch.len], ch)) return null;
        return ch.len;
    }
};

/// Per-million-byte rate, floored, so measurements stay integers.
fn perMillion(count: u64, bytes: u64) u64 {
    return if (bytes == 0) 0 else count * 1_000_000 / bytes;
}

fn inventoryFinding(ctx: *const Context, kind: SubjectKind, subject: []const u8, t: *const Tally, scanned: []const CollectionStats) !Finding {
    var total_bytes: u64 = 0;
    for (scanned) |b| total_bytes += b.inspected_bytes;
    // One row per in-scope collection, including collections with zero
    // occurrences, so distributions compare like with like.
    const rows = try ctx.gpa.alloc(CollectionStats, scanned.len);
    for (scanned, rows) |b, *row| {
        const hit = t.by_collection.find(b.collection) orelse CollectionStats{ .collection = b.collection };
        row.* = .{ .collection = b.collection, .inspected_bytes = b.inspected_bytes, .occurrences = hit.occurrences, .records = hit.records };
    }
    return .{
        .subject_kind = kind,
        .subject = subject,
        .occurrence_count = t.count,
        .record_count = t.records,
        .measurements = try ctx.gpa.dupe(Measurement, &.{
            .{ .name = "occurrences", .value = t.count },
            .{ .name = "records", .value = t.records },
            .{ .name = "inspected_bytes", .value = total_bytes },
            .{ .name = "per_million_bytes", .value = perMillion(t.count, total_bytes) },
        }),
        .by_collection = rows,
        .occurrences = t.occurrences.items,
    };
}

fn literalInventory(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.LiteralInventory) !RuleResult {
    const matcher: LiteralMatcher = .{ .dispatch = try .init(ctx.gpa, p.literals, !p.case_sensitive), .literals = p.literals, .p = p };
    const tallies = try ctx.gpa.alloc(Tally, p.literals.len);
    @memset(tallies, .{});
    var scanned: CollectionTable = .{};
    try scanMask(ctx, scope, &matcher, tallies, &scanned);
    const rows = try scanned.sorted(ctx.gpa);
    var findings: std.ArrayList(Finding) = .empty;
    for (p.literals, tallies) |lit, *t| {
        if (t.count >= p.min_occurrences) try findings.append(ctx.gpa, try inventoryFinding(ctx, .literal, lit, t, rows));
    }
    return .{ .findings = findings.items, .candidates = findings.items.len };
}

fn punctuationInventory(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.PunctuationInventory) !RuleResult {
    const matcher: CharacterMatcher = .{ .dispatch = try .init(ctx.gpa, p.characters, false), .characters = p.characters };
    const tallies = try ctx.gpa.alloc(Tally, p.characters.len);
    @memset(tallies, .{});
    var scanned: CollectionTable = .{};
    try scanMask(ctx, scope, &matcher, tallies, &scanned);
    const rows = try scanned.sorted(ctx.gpa);
    const findings = try ctx.gpa.alloc(Finding, p.characters.len);
    for (p.characters, tallies, findings) |ch, *t, *f| f.* = try inventoryFinding(ctx, .character, ch, t, rows);
    return .{ .findings = findings, .candidates = findings.len };
}

// ---------------------------------------------------------------------------
// Document structure
// ---------------------------------------------------------------------------

/// Group records by their outline: the headings at the selected levels, in
/// order, one line each (`## Title`, or `##` without titles). Titles drop a
/// trailing `{#anchor}`. A record's occurrence spans its first to its last
/// outline heading.
fn sectionFingerprints(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.SectionFingerprints) !RuleResult {
    var groups: Groups = .{};
    var outline: std.ArrayList(u8) = .empty;
    var headings: std.ArrayList(u32) = .empty;
    for (ctx.idx.sources, 0..) |src, si| {
        const insp = src.inspection orelse continue;
        if (ctx.excluded.len > 0 and ctx.excluded[si]) continue;
        if (!scope.includesCollection(ctx.cat.entries[si].collection)) continue;
        outline.clearRetainingCapacity();
        headings.clearRetainingCapacity();
        for (insp.blocks, 0..) |blk, bi| {
            if (blk.kind != .heading or blk.section == inspect.no_section) continue;
            const sec = insp.sections[blk.section];
            if (sec.level < p.min_level or sec.level > p.max_level) continue;
            if (headings.items.len > 0) try outline.append(ctx.gpa, '\n');
            try outline.appendNTimes(ctx.gpa, '#', sec.level);
            if (p.titles) {
                try outline.append(ctx.gpa, ' ');
                try outline.appendSlice(ctx.gpa, populations.normalizeTitle(sec.title));
            }
            try headings.append(ctx.gpa, @intCast(bi));
        }
        if (headings.items.len == 0 or headings.items.len > max_outline_headings) continue;
        const first = insp.blocks[headings.items[0]].span;
        const last = insp.blocks[headings.items[headings.items.len - 1]].span;
        try groups.add(ctx, try ctx.gpa.dupe(u8, outline.items), @intCast(headings.items.len), .{
            .source = @intCast(si),
            .block = headings.items[0],
            .start = first.start,
            .end = last.end,
            .line_start = first.line_start,
            .line_end = last.line_end,
            .column = columnOf(ctx.cat.entries[si].bytes, first.start),
        });
    }
    return groups.finish(ctx, .outline, "headings", 2, p.min_records);
}

// ---------------------------------------------------------------------------
// Populations
// ---------------------------------------------------------------------------

/// One occurrence per member: the span from its first to its last member
/// block. The physical occurrence map of the population.
fn memberOccurrence(ctx: *const Context, m: populations.Member) Occurrence {
    const insp = &ctx.idx.sources[m.source].inspection.?;
    const first = insp.blocks[m.blocks[0]].span;
    const last = insp.blocks[m.blocks[m.blocks.len - 1]].span;
    return .{
        .source = m.source,
        .block = m.blocks[0],
        .start = first.start,
        .end = last.end,
        .line_start = first.line_start,
        .line_end = last.line_end,
        .column = columnOf(ctx.cat.entries[m.source].bytes, first.start),
    };
}

/// Report populations of the selected declarations, in population id
/// order. A population is in scope when its standalone record's collection
/// is, and no member record is excluded.
fn companionCopies(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.CompanionCopies) !RuleResult {
    var findings: std.ArrayList(Finding) = .empty;
    var candidates: u64 = 0;
    for (ctx.idx.populations.list, 0..) |pop, pi| {
        if (std.mem.indexOfScalar(usize, p.populations, pop.declaration) == null) continue;
        if (!scope.includesCollection(ctx.cat.entries[pop.members[0].source].collection)) continue;
        const excluded = for (pop.members) |m| {
            if (ctx.excluded.len > 0 and ctx.excluded[m.source]) break true;
        } else false;
        if (excluded) continue;
        const c = pop.comparison orelse populations.Comparison{ .copy = .not_located };
        if (p.report == .divergent and pop.status == .resolved and c.copy == .exact) continue;
        candidates += 1;
        if (findings.items.len == max_findings_per_rule) continue;
        var occs: std.ArrayList(Occurrence) = .empty;
        var records: u64 = 0;
        for (pop.members) |m| {
            records += 1;
            if (m.blocks.len > 0) try occs.append(ctx.gpa, memberOccurrence(ctx, m));
        }
        try findings.append(ctx.gpa, .{
            .subject_kind = .population,
            .subject = pop.id,
            .occurrence_count = occs.items.len,
            .record_count = records,
            .measurements = try ctx.gpa.dupe(Measurement, &.{
                .{ .name = "members", .value = pop.members.len },
                .{ .name = "standalone_blocks", .value = c.standalone_blocks },
                .{ .name = "exact", .value = c.exact },
                .{ .name = "formatting_differs", .value = c.formatting_differs },
                .{ .name = "text_differs", .value = c.text_differs },
                .{ .name = "missing_from_embedded", .value = c.missing_from_embedded },
                .{ .name = "extra_in_embedded", .value = c.extra_in_embedded },
            }),
            .occurrences = occs.items,
            .population = @intCast(pi),
        });
    }
    return .{ .findings = findings.items, .candidates = candidates };
}

// ---------------------------------------------------------------------------
// Phrases (word n-grams)
// ---------------------------------------------------------------------------

/// Distinct phrases a rule counts. Once reached, unseen phrases are not
/// admitted; the rule reports `max_distinct_phrases` with the occurrences
/// it could not count.
pub const max_distinct_phrases: usize = 1_000_000;
/// Phrases whose normalized text is longer are not counted.
pub const max_phrase_bytes: usize = 256;

/// An occurrence spanning words `first..=last` of one source.
fn wordsOccurrence(src: *const indexes.SourceIndex, si: usize, first: indexes.Word, last: indexes.Word) Occurrence {
    const a = src.lineColumn(first.start);
    return .{
        .source = @intCast(si),
        .block = first.block,
        .start = first.start,
        .end = last.end,
        .line_start = a.line,
        .line_end = src.lineColumn(last.end - 1).line,
        .column = a.column,
    };
}

/// Calls `f.phrase(si, words[i - n + 1 ..][0..n])` for every in-scope window
/// of `n` words that stays inside one block and crosses no sentence break.
fn forEachPhrase(ctx: *const Context, scope: *const rulepack.Scope, n: usize, f: anytype) !void {
    for (ctx.idx.sources, 0..) |*src, si| {
        var run_len: usize = 0;
        for (src.words, 0..) |w, i| {
            run_len = if (w.break_before or (i > 0 and src.words[i - 1].block != w.block)) 1 else run_len + 1;
            if (run_len < n or !ctx.inScope(scope, si, w.block)) continue;
            try f.phrase(si, src.words[i + 1 - n .. i + 1]);
        }
    }
}

/// The phrase's words joined by one space, ASCII-folded unless case
/// sensitive. Null when longer than `max_phrase_bytes`.
fn phraseKey(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, mask: []const u8, words: []const indexes.Word, case_sensitive: bool) !?[]const u8 {
    buf.clearRetainingCapacity();
    for (words, 0..) |w, i| {
        if (buf.items.len + (w.end - w.start) + 1 > max_phrase_bytes + 1) return null;
        if (i > 0) try buf.append(gpa, ' ');
        const start = buf.items.len;
        try buf.appendSlice(gpa, mask[w.start..w.end]);
        if (!case_sensitive) for (buf.items[start..]) |*c| {
            c.* = std.ascii.toLower(c.*);
        };
    }
    return buf.items;
}

const PhraseCount = struct { count: u64 = 0, records: u64 = 0, last_source: u32 = std.math.maxInt(u32) };

/// Count every phrase, keep those meeting the thresholds, then rescan to
/// collect the kept phrases' occurrences and per-collection distribution.
/// Memory is bounded by `max_distinct_phrases`, never by occurrences.
fn phraseFrequency(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.PhraseFrequency) !RuleResult {
    const gpa = ctx.gpa;
    const Count = struct {
        ctx: *const Context,
        p: rulepack.PhraseFrequency,
        map: std.StringHashMapUnmanaged(PhraseCount) = .empty,
        buf: std.ArrayList(u8) = .empty,
        dropped: u64 = 0,

        fn phrase(self: *@This(), si: usize, words: []const indexes.Word) !void {
            const key = try phraseKey(&self.buf, self.ctx.gpa, self.ctx.idx.sources[si].mask, words, self.p.case_sensitive) orelse return;
            const entry = self.map.getPtr(key) orelse blk: {
                if (self.map.count() == max_distinct_phrases) {
                    self.dropped += 1;
                    return;
                }
                const owned = try self.ctx.gpa.dupe(u8, key);
                try self.map.put(self.ctx.gpa, owned, .{});
                break :blk self.map.getPtr(owned).?;
            };
            entry.count += 1;
            if (entry.last_source != si) {
                entry.records += 1;
                entry.last_source = @intCast(si);
            }
        }
    };
    var counts: Count = .{ .ctx = ctx, .p = p };
    try forEachPhrase(ctx, scope, p.n, &counts);

    const Kept = struct { key: []const u8, c: PhraseCount };
    var kept: std.ArrayList(Kept) = .empty;
    var it = counts.map.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.count >= p.min_occurrences and e.value_ptr.records >= p.min_records) try kept.append(gpa, .{ .key = e.key_ptr.*, .c = e.value_ptr.* });
    }
    std.mem.sort(Kept, kept.items, {}, struct {
        fn less(_: void, a: Kept, b: Kept) bool {
            if (a.c.records != b.c.records) return a.c.records > b.c.records;
            if (a.c.count != b.c.count) return a.c.count > b.c.count;
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.less);
    const n = @min(kept.items.len, max_findings_per_rule);

    const Collect = struct {
        ctx: *const Context,
        p: rulepack.PhraseFrequency,
        index: std.StringHashMapUnmanaged(usize) = .empty,
        tallies: []Tally,
        collections: []CollectionCounter,
        buf: std.ArrayList(u8) = .empty,

        fn phrase(self: *@This(), si: usize, words: []const indexes.Word) !void {
            const src = &self.ctx.idx.sources[si];
            const key = try phraseKey(&self.buf, self.ctx.gpa, src.mask, words, self.p.case_sensitive) orelse return;
            const fi = self.index.get(key) orelse return;
            const collection = self.ctx.cat.entries[si].collection;
            if (self.tallies[fi].last_source != si) self.collections[fi].see(collection);
            try self.tallies[fi].record(self.ctx.gpa, collection, wordsOccurrence(src, si, words[0], words[words.len - 1]));
        }
    };
    var collect: Collect = .{ .ctx = ctx, .p = p, .tallies = try gpa.alloc(Tally, n), .collections = try gpa.alloc(CollectionCounter, n) };
    @memset(collect.tallies, .{});
    @memset(collect.collections, .{});
    for (kept.items[0..n], 0..) |k, i| try collect.index.put(gpa, k.key, i);
    if (n > 0) try forEachPhrase(ctx, scope, p.n, &collect);

    var scanned: CollectionTable = .{};
    var truncated_sources: u64 = 0;
    for (ctx.idx.sources, 0..) |src, si| {
        const insp = src.inspection orelse continue;
        var counted = false;
        for (insp.blocks, 0..) |blk, bi| {
            if (!ctx.inScope(scope, si, @intCast(bi))) continue;
            (try scanned.get(gpa, ctx.cat.entries[si].collection)).inspected_bytes += blk.span.end - blk.span.start;
            counted = true;
        }
        if (counted and src.words_truncated) truncated_sources += 1;
    }
    const rows = try scanned.sorted(gpa);
    const findings = try gpa.alloc(Finding, n);
    for (kept.items[0..n], findings, collect.tallies, collect.collections) |k, *f, *t, cc| {
        f.* = try inventoryFinding(ctx, .phrase, k.key, t, rows);
        const base = f.measurements;
        f.measurements = try gpa.dupe(Measurement, &.{
            base[0],
            base[1],
            .{ .name = "collections", .value = cc.count() },
            .{ .name = "words", .value = p.n },
            .{ .name = "bytes", .value = k.key.len },
            base[2],
            base[3],
        });
    }
    var limits: std.ArrayList(Limit) = .empty;
    if (counts.dropped > 0) try limits.append(gpa, .{ .bound = "max_distinct_phrases", .count = counts.dropped });
    if (truncated_sources > 0) try limits.append(gpa, .{ .bound = "max_words_per_source", .count = truncated_sources });
    return .{ .findings = findings, .candidates = kept.items.len, .limits = limits.items };
}

// ---------------------------------------------------------------------------
// Placeholders
// ---------------------------------------------------------------------------

const todo_markers = [_][]const u8{ "FIXME", "TBA", "TBD", "TK", "TODO", "XXX" };
/// Longest template token (`{{ … }}` or `{% … %}`) or bracket placeholder.
pub const max_placeholder_bytes: usize = 128;

fn bracketPlaceholder(content: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, content, " "), "citation needed")) return true;
    var upper: usize = 0;
    for (content) |c| {
        if (std.ascii.isLower(c)) return false;
        if (std.ascii.isUpper(c)) upper += 1;
    }
    return upper >= 2;
}

/// Length of the placeholder at `i` in `mask[lo..hi]`, or null.
fn placeholderAt(p: rulepack.PlaceholderLiterals, literals: *const Dispatch, mask: []const u8, i: usize, lo: usize, hi: usize) ?usize {
    const c = mask[i];
    const boundary = !wordBefore(mask, lo, i);
    if (p.classes.contains(.todo_markers) and boundary and c >= 'F' and c <= 'X') {
        for (todo_markers) |m| {
            if (std.mem.startsWith(u8, mask[i..hi], m) and !wordAt(mask, i + m.len, hi)) return m.len;
        }
    }
    if (p.classes.contains(.lorem_ipsum) and boundary and (c == 'l' or c == 'L')) {
        const m = "lorem ipsum";
        if (i + m.len <= hi and std.ascii.eqlIgnoreCase(mask[i .. i + m.len], m) and !wordAt(mask, i + m.len, hi)) return m.len;
    }
    if (p.classes.contains(.template_tokens) and c == '{' and i + 1 < hi and (mask[i + 1] == '{' or mask[i + 1] == '%')) {
        const close: []const u8 = if (mask[i + 1] == '{') "}}" else "%}";
        const limit = @min(hi, i + max_placeholder_bytes);
        var j = i + 2;
        while (j + 1 < limit and mask[j] != '\n') : (j += 1) {
            if (mask[j] == close[0] and mask[j + 1] == close[1]) return j + 2 - i;
        }
    }
    if (p.classes.contains(.bracket_placeholders) and c == '[') {
        const limit = @min(hi, i + max_placeholder_bytes);
        var j = i + 1;
        while (j < limit and mask[j] != '\n' and mask[j] != '[') : (j += 1) {
            if (mask[j] == ']') return if (j > i + 1 and bracketPlaceholder(mask[i + 1 .. j])) j + 1 - i else null;
        }
    }
    // Literals match whole words: an edge that is a word character must
    // not continue a word in the text.
    for (literals.table[c]) |li| {
        const lit = p.literals[li];
        if (!std.mem.startsWith(u8, mask[i..hi], lit)) continue;
        if (wordAt(lit, 0, lit.len) and !boundary) continue;
        if (wordBefore(lit, 0, lit.len) and wordAt(mask, i + lit.len, hi)) continue;
        return lit.len;
    }
    return null;
}

/// Group placeholder matches by their exact text.
fn placeholderLiterals(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.PlaceholderLiterals) !RuleResult {
    var groups: Groups = .{};
    const literals: Dispatch = try .init(ctx.gpa, p.literals, false);
    for (ctx.idx.sources, 0..) |src, si| {
        const insp = src.inspection orelse continue;
        for (insp.blocks, 0..) |blk, bi| {
            if (!ctx.inScope(scope, si, @intCast(bi))) continue;
            var line = blk.span.line_start;
            var line_start: usize = blk.span.start;
            var i: usize = blk.span.start;
            while (i < blk.span.end) {
                if (src.mask[i] == '\n') {
                    line += 1;
                    line_start = i + 1;
                    i += 1;
                    continue;
                }
                const len = placeholderAt(p, &literals, src.mask, i, blk.span.start, blk.span.end) orelse {
                    i += 1;
                    continue;
                };
                try groups.add(ctx, src.mask[i .. i + len], 0, .{
                    .source = @intCast(si),
                    .block = @intCast(bi),
                    .start = @intCast(i),
                    .end = @intCast(i + len),
                    .line_start = line,
                    .line_end = line,
                    .column = @intCast(i - line_start + 1),
                });
                i += len;
            }
        }
    }
    return groups.finish(ctx, .placeholder, "", 1, p.min_records);
}

// ---------------------------------------------------------------------------
// Near-duplicate passages
// ---------------------------------------------------------------------------

/// Smallest shingle hashes kept per passage text for candidate generation.
pub const near_sketch_size: usize = 32;
/// Sketch buckets with more texts are skipped: a shingle shared by that
/// many texts is boilerplate, and comparing all of them is quadratic.
pub const max_bucket_texts: usize = 64;
/// Distinct candidate pairs a rule tracks.
pub const max_candidate_pairs: usize = 1_000_000;
/// Candidate pairs a rule measures exactly, best candidates first.
pub const max_compared_pairs: usize = 200_000;
/// Matched spans listed per near-duplicate finding.
pub const max_listed_matches: usize = 128;
/// Candidate pairs must share at least this many sketch hashes.
const min_shared_sketch: u32 = 2;

/// One distinct passage text: the in-scope blocks whose words, joined by
/// one space and case-folded unless case sensitive, are equal.
const NearText = struct {
    key: []const u8,
    /// Byte offset of every word in `key`.
    offsets: []const u32,
    /// Sorted, unique shingle hashes.
    shingles: []const u64,
    /// The first block with this text: source and first word index.
    rep_source: u32,
    rep_word: u32,
    count: u64 = 0,
    units: std.ArrayList(Occurrence) = .empty,
    /// Distinct sources, ascending.
    sources: std.ArrayList(u32) = .empty,

    fn shingle(self: *const NearText, i: usize, k: usize) []const u8 {
        const end = if (i + k < self.offsets.len) self.offsets[i + k] - 1 else self.key.len;
        return self.key[self.offsets[i]..end];
    }
};

fn shingleHash(s: []const u8) u64 {
    return std.hash.Wyhash.hash(0, s);
}

fn containsHash(sorted: []const u64, h: u64) bool {
    return std.sort.binarySearch(u64, sorted, h, struct {
        fn order(key: u64, item: u64) std.math.Order {
            return std.math.order(key, item);
        }
    }.order) != null;
}

fn sharedCount(a: []const u64, b: []const u64) u64 {
    var i: usize = 0;
    var j: usize = 0;
    var n: u64 = 0;
    while (i < a.len and j < b.len) {
        if (a[i] == b[j]) {
            n += 1;
            i += 1;
            j += 1;
        } else if (a[i] < b[j]) i += 1 else j += 1;
    }
    return n;
}

fn unionCount(a: []const u32, b: []const u32) u64 {
    var i: usize = 0;
    var j: usize = 0;
    var n: u64 = 0;
    while (i < a.len or j < b.len) : (n += 1) {
        if (j == b.len or (i < a.len and a[i] < b[j])) {
            i += 1;
        } else if (i == a.len or b[j] < a[i]) {
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
    return n;
}

fn lessOccurrence(_: void, a: Occurrence, b: Occurrence) bool {
    return if (a.source != b.source) a.source < b.source else a.start < b.start;
}

/// Words of `x`'s first block covered by a shingle that `y` also has, as
/// maximal runs.
fn sharedRuns(ctx: *const Context, out: *std.ArrayList(Match), side: u1, x: *const NearText, y: *const NearText, k: usize) !void {
    const n = x.offsets.len;
    const covered = try ctx.gpa.alloc(bool, n);
    @memset(covered, false);
    for (0..n + 1 - k) |i| {
        if (containsHash(y.shingles, shingleHash(x.shingle(i, k)))) @memset(covered[i .. i + k], true);
    }
    const src = &ctx.idx.sources[x.rep_source];
    const words = src.words[x.rep_word..][0..n];
    var i: usize = 0;
    while (i < n) {
        if (!covered[i]) {
            i += 1;
            continue;
        }
        var j = i;
        while (j + 1 < n and covered[j + 1]) j += 1;
        try out.append(ctx.gpa, .{ .side = side, .span = wordsOccurrence(src, x.rep_source, words[i], words[j]), .words = @intCast(j + 1 - i) });
        i = j + 1;
    }
}

/// Pairs of distinct passage texts whose word-shingle sets are similar.
/// Candidates come from shared sketch hashes in capped buckets, never from
/// comparing all pairs; each candidate is then measured exactly.
fn nearDuplicatePassages(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.NearDuplicatePassages) !RuleResult {
    const gpa = ctx.gpa;
    const k: usize = p.shingle_words;
    var texts: std.ArrayList(NearText) = .empty;
    var by_key: std.StringHashMapUnmanaged(u32) = .empty;
    var buf: std.ArrayList(u8) = .empty;
    var offsets: std.ArrayList(u32) = .empty;
    var too_long: u64 = 0;
    var truncated_sources: u64 = 0;
    for (ctx.idx.sources, 0..) |*src, si| {
        const insp = src.inspection orelse continue;
        var in_scope = false;
        var i: usize = 0;
        while (i < src.words.len) {
            const block = src.words[i].block;
            var j = i;
            while (j < src.words.len and src.words[j].block == block) j += 1;
            const first = i;
            i = j;
            if (!ctx.inScope(scope, si, block)) continue;
            in_scope = true;
            if (j - first < p.min_words) continue;
            if (j - first > rulepack.max_passage_words) {
                too_long += 1;
                continue;
            }
            buf.clearRetainingCapacity();
            offsets.clearRetainingCapacity();
            for (src.words[first..j], 0..) |w, wi| {
                if (wi > 0) try buf.append(gpa, ' ');
                try offsets.append(gpa, @intCast(buf.items.len));
                const start = buf.items.len;
                try buf.appendSlice(gpa, src.mask[w.start..w.end]);
                if (!p.case_sensitive) for (buf.items[start..]) |*c| {
                    c.* = std.ascii.toLower(c.*);
                };
            }
            const gop = try by_key.getOrPut(gpa, buf.items);
            if (!gop.found_existing) {
                gop.key_ptr.* = try gpa.dupe(u8, buf.items);
                gop.value_ptr.* = @intCast(texts.items.len);
                var t: NearText = .{ .key = gop.key_ptr.*, .offsets = try gpa.dupe(u32, offsets.items), .shingles = &.{}, .rep_source = @intCast(si), .rep_word = @intCast(first) };
                const hashes = try gpa.alloc(u64, t.offsets.len + 1 - k);
                for (hashes, 0..) |*h, hi| h.* = shingleHash(t.shingle(hi, k));
                std.mem.sort(u64, hashes, {}, std.sort.asc(u64));
                var u: usize = 0;
                for (hashes) |h| {
                    if (u > 0 and hashes[u - 1] == h) continue;
                    hashes[u] = h;
                    u += 1;
                }
                t.shingles = hashes[0..u];
                try texts.append(gpa, t);
            }
            const t = &texts.items[gop.value_ptr.*];
            t.count += 1;
            if (t.sources.items.len == 0 or t.sources.items[t.sources.items.len - 1] != si) try t.sources.append(gpa, @intCast(si));
            if (t.units.items.len < max_occurrences_per_finding) {
                const span = insp.blocks[block].span;
                try t.units.append(gpa, .{ .source = @intCast(si), .block = block, .start = span.start, .end = span.end, .line_start = span.line_start, .line_end = span.line_end, .column = src.lineColumn(span.start).column });
            }
        }
        if (in_scope and src.words_truncated) truncated_sources += 1;
    }

    // Sort by hash then text index to preserve pair admission order at the
    // cap without a hash table and a separate allocation per sketch hash.
    const Member = struct {
        hash: u64,
        text: u32,

        fn less(_: void, a: @This(), b: @This()) bool {
            return if (a.hash != b.hash) a.hash < b.hash else a.text < b.text;
        }
    };
    var count: usize = 0;
    for (texts.items) |t| count += @min(t.shingles.len, near_sketch_size);
    const sketch = try gpa.alloc(Member, count);
    var next: usize = 0;
    for (texts.items, 0..) |t, ti| {
        for (t.shingles[0..@min(t.shingles.len, near_sketch_size)]) |h| {
            sketch[next] = .{ .hash = h, .text = @intCast(ti) };
            next += 1;
        }
    }
    std.mem.sortUnstable(Member, sketch, {}, Member.less);
    var pairs: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    var skipped_buckets: u64 = 0;
    var dropped_pairs: u64 = 0;
    var start: usize = 0;
    while (start < sketch.len) {
        var end = start + 1;
        while (end < sketch.len and sketch[end].hash == sketch[start].hash) end += 1;
        const members = sketch[start..end];
        start = end;
        if (members.len < 2) continue;
        if (members.len > max_bucket_texts) {
            skipped_buckets += 1;
            continue;
        }
        for (members, 0..) |a, ai| for (members[ai + 1 ..]) |b| {
            const pk = (@as(u64, a.text) << 32) | b.text;
            if (pairs.getPtr(pk)) |c| {
                c.* += 1;
            } else if (pairs.count() == max_candidate_pairs) {
                dropped_pairs += 1;
            } else try pairs.put(gpa, pk, 1);
        };
    }
    const Candidate = struct { key: u64, shared: u32 };
    var candidates: std.ArrayList(Candidate) = .empty;
    var pit = pairs.iterator();
    while (pit.next()) |e| {
        if (e.value_ptr.* >= min_shared_sketch) try candidates.append(gpa, .{ .key = e.key_ptr.*, .shared = e.value_ptr.* });
    }
    std.mem.sort(Candidate, candidates.items, {}, struct {
        fn less(_: void, a: Candidate, b: Candidate) bool {
            return if (a.shared != b.shared) a.shared > b.shared else a.key < b.key;
        }
    }.less);
    const compared = @min(candidates.items.len, max_compared_pairs);

    // Exact measurement of each compared candidate.
    const Pair = struct { a: u32, b: u32, shared: u64, similarity: u64, subject: []const u8 };
    var kept: std.ArrayList(Pair) = .empty;
    for (candidates.items[0..compared]) |c| {
        var a: u32 = @intCast(c.key >> 32);
        var b: u32 = @truncate(c.key);
        if (std.mem.order(u8, texts.items[b].key, texts.items[a].key) == .lt) std.mem.swap(u32, &a, &b);
        const ta = &texts.items[a];
        const tb = &texts.items[b];
        if (unionCount(ta.sources.items, tb.sources.items) < 2) continue;
        const shared = sharedCount(ta.shingles, tb.shingles);
        const similarity = shared * 100 / (ta.shingles.len + tb.shingles.len - shared);
        if (similarity < p.min_similarity) continue;
        try kept.append(gpa, .{ .a = a, .b = b, .shared = shared, .similarity = similarity, .subject = try std.mem.concat(gpa, u8, &.{ ta.key, "\n\u{2248}\n", tb.key }) });
    }
    std.mem.sort(Pair, kept.items, {}, struct {
        fn less(_: void, x: Pair, y: Pair) bool {
            if (x.similarity != y.similarity) return x.similarity > y.similarity;
            if (x.shared != y.shared) return x.shared > y.shared;
            return std.mem.order(u8, x.subject, y.subject) == .lt;
        }
    }.less);

    const n = @min(kept.items.len, max_findings_per_rule);
    const findings = try gpa.alloc(Finding, n);
    for (kept.items[0..n], findings) |pr, *f| {
        const ta = &texts.items[pr.a];
        const tb = &texts.items[pr.b];
        const occs = try std.mem.concat(gpa, Occurrence, &.{ ta.units.items, tb.units.items });
        std.mem.sort(Occurrence, occs, {}, lessOccurrence);
        var matches: std.ArrayList(Match) = .empty;
        try sharedRuns(ctx, &matches, 0, ta, tb, k);
        try sharedRuns(ctx, &matches, 1, tb, ta, k);
        const records = unionCount(ta.sources.items, tb.sources.items);
        f.* = .{
            .subject_kind = .passage_pair,
            .subject = pr.subject,
            .occurrence_count = ta.count + tb.count,
            .record_count = records,
            .measurements = try gpa.dupe(Measurement, &.{
                .{ .name = "occurrences", .value = ta.count + tb.count },
                .{ .name = "records", .value = records },
                .{ .name = "words_a", .value = ta.offsets.len },
                .{ .name = "words_b", .value = tb.offsets.len },
                .{ .name = "shingles_a", .value = ta.shingles.len },
                .{ .name = "shingles_b", .value = tb.shingles.len },
                .{ .name = "shared_shingles", .value = pr.shared },
                .{ .name = "similarity_percent", .value = pr.similarity },
                .{ .name = "containment_percent", .value = pr.shared * 100 / @min(ta.shingles.len, tb.shingles.len) },
            }),
            .occurrences = occs[0..@min(occs.len, max_occurrences_per_finding)],
            .matches = matches.items[0..@min(matches.items.len, max_listed_matches)],
            .match_count = matches.items.len,
        };
    }
    var limits: std.ArrayList(Limit) = .empty;
    if (too_long > 0) try limits.append(gpa, .{ .bound = "max_passage_words", .count = too_long });
    if (skipped_buckets > 0) try limits.append(gpa, .{ .bound = "max_bucket_texts", .count = skipped_buckets });
    if (dropped_pairs > 0) try limits.append(gpa, .{ .bound = "max_candidate_pairs", .count = dropped_pairs });
    if (candidates.items.len > compared) try limits.append(gpa, .{ .bound = "max_compared_pairs", .count = candidates.items.len - compared });
    if (truncated_sources > 0) try limits.append(gpa, .{ .bound = "max_words_per_source", .count = truncated_sources });
    return .{ .findings = findings, .candidates = kept.items.len, .limits = limits.items };
}

// ---------------------------------------------------------------------------
// Links and formatting
// ---------------------------------------------------------------------------

fn linkKind(k: inspect.InlineKind) ?rulepack.LinkKind {
    return switch (k) {
        .link => .link,
        .image => .image,
        .autolink => .autolink,
        .wiki_link => .wiki_link,
        .reference_link => .reference_link,
        .reference_definition => .reference_definition,
        .code_span, .html, .comment => null,
    };
}

fn spanOccurrence(src: *const indexes.SourceIndex, si: usize, block: u32, start: u32, end: u32) Occurrence {
    const a = src.lineColumn(start);
    return .{ .source = @intCast(si), .block = block, .start = start, .end = end, .line_start = a.line, .line_end = src.lineColumn(@max(start, end -| 1)).line, .column = a.column };
}

/// Group link and reference targets, exactly as written, with a count per
/// link kind. Offline: targets are never resolved or fetched.
fn linkInventory(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.LinkInventory) !RuleResult {
    const kinds_n = std.meta.tags(rulepack.LinkKind).len;
    var groups: Groups = .{};
    var by_kind: std.StringHashMapUnmanaged([kinds_n]u64) = .empty;
    for (ctx.idx.sources, 0..) |*src, si| {
        const bytes = ctx.cat.entries[si].bytes;
        for (src.inlines) |il| {
            const kind = linkKind(il.kind) orelse continue;
            if (!p.kinds.contains(kind) or !ctx.inScope(scope, si, il.block)) continue;
            const target = bytes[il.target_start..il.target_end];
            try groups.add(ctx, target, 0, spanOccurrence(src, si, il.block, il.start, il.end));
            const gop = try by_kind.getOrPut(ctx.gpa, target);
            if (!gop.found_existing) gop.value_ptr.* = @splat(0);
            gop.value_ptr[@backingInt(kind)] += 1;
        }
    }
    const r = try groups.finish(ctx, .link_target, "", p.min_occurrences, 1);
    for (@constCast(r.findings)) |*f| {
        var m: std.ArrayList(Measurement) = .empty;
        try m.appendSlice(ctx.gpa, f.measurements);
        const counts = by_kind.get(f.subject).?;
        for (std.meta.tags(rulepack.LinkKind)) |k| {
            if (p.kinds.contains(k)) try m.append(ctx.gpa, .{ .name = @tagName(k), .value = counts[@backingInt(k)] });
        }
        f.measurements = m.items;
    }
    return r;
}

fn inlineFeature(k: inspect.InlineKind) ?rulepack.Feature {
    return switch (k) {
        .code_span => .@"inline.code_span",
        .link => .@"inline.link",
        .image => .@"inline.image",
        .autolink => .@"inline.autolink",
        .wiki_link => .@"inline.wiki_link",
        .reference_link => .@"inline.reference_link",
        .html => .@"inline.html",
        .comment, .reference_definition => null,
    };
}

fn blockFeature(k: inspect.BlockKind) rulepack.Feature {
    return switch (k) {
        .paragraph => .@"block.paragraph",
        .heading => .@"block.heading",
        .blockquote => .@"block.blockquote",
        .list_item => .@"block.list_item",
        .table => .@"block.table",
        .code => .@"block.code",
        .html => .@"block.html",
        .comment => .@"block.comment",
    };
}

/// Open emphasis delimiter runs tracked per block.
const max_open_delimiters = 64;

/// Emphasis, strong, and strikethrough spans of one block's mask, by a
/// bounded delimiter stack: a run of `*`, `_`, or `~~` that can open is
/// pushed, and a run that can close pairs with the nearest open run of the
/// same character. One delimiter is emphasis, two strong, three both;
/// `~~` is strikethrough. This approximates CommonMark's delimiter rules;
/// it never builds an inline tree.
fn emphasisSpans(mask: []const u8, s: usize, e: usize, out: anytype) !void {
    const Open = struct { c: u8, len: usize, pos: usize };
    var stack: [max_open_delimiters]Open = undefined;
    var depth: usize = 0;
    var i = s;
    while (i < e) {
        const c = mask[i];
        if (c != '*' and c != '_' and c != '~') {
            i += 1;
            continue;
        }
        var n: usize = 0;
        while (i + n < e and mask[i + n] == c) n += 1;
        defer i += n;
        if (c == '~' and n != 2) continue;
        const prev: u8 = if (i > s) mask[i - 1] else ' ';
        const next: u8 = if (i + n < e) mask[i + n] else ' ';
        var opens = !std.ascii.isWhitespace(next);
        var closes = !std.ascii.isWhitespace(prev);
        if (c == '_') {
            opens = opens and !std.ascii.isAlphanumeric(prev);
            closes = closes and !std.ascii.isAlphanumeric(next);
        }
        if (closes) {
            var d = depth;
            const match: ?usize = while (d > 0) {
                d -= 1;
                if (stack[d].c == c) break d;
            } else null;
            if (match) |m| {
                const o = stack[m];
                depth = m;
                const end = i + n;
                if (c == '~') {
                    try out.feature(.@"inline.strikethrough", o.pos, end);
                } else switch (@min(o.len, n, 3)) {
                    1 => try out.feature(.@"inline.emphasis", o.pos, end),
                    2 => try out.feature(.@"inline.strong", o.pos, end),
                    else => {
                        try out.feature(.@"inline.strong", o.pos, end);
                        try out.feature(.@"inline.emphasis", o.pos, end);
                    },
                }
                continue;
            }
        }
        if (opens and depth < max_open_delimiters) {
            stack[depth] = .{ .c = c, .len = n, .pos = i };
            depth += 1;
        }
    }
}

/// Per-collection counts of block kinds and inline formatting in scope:
/// one finding per selected feature, including features that never occur.
fn formattingComposition(ctx: *const Context, scope: *const rulepack.Scope, p: rulepack.FormattingComposition) !RuleResult {
    const gpa = ctx.gpa;
    const features = std.meta.tags(rulepack.Feature);
    const tallies = try gpa.alloc(Tally, features.len);
    @memset(tallies, .{});
    var scanned: CollectionTable = .{};
    const Out = struct {
        ctx: *const Context,
        p: rulepack.FormattingComposition,
        tallies: []Tally,
        src: *const indexes.SourceIndex,
        si: usize,
        block: u32,

        fn feature(self: *@This(), f: rulepack.Feature, start: usize, end: usize) !void {
            if (!self.p.features.contains(f)) return;
            try self.tallies[@backingInt(f)].record(self.ctx.gpa, self.ctx.cat.entries[self.si].collection, spanOccurrence(self.src, self.si, self.block, @intCast(start), @intCast(end)));
        }
    };
    for (ctx.idx.sources, 0..) |*src, si| {
        const insp = src.inspection orelse continue;
        const bytes = ctx.cat.entries[si].bytes;
        var next_inline: usize = 0;
        for (insp.blocks, 0..) |blk, bi| {
            const b: u32 = @intCast(bi);
            while (next_inline < src.inlines.len and src.inlines[next_inline].block < b) next_inline += 1;
            if (!ctx.inScope(scope, si, b)) continue;
            (try scanned.get(gpa, ctx.cat.entries[si].collection)).inspected_bytes += blk.span.end - blk.span.start;
            var out: Out = .{ .ctx = ctx, .p = p, .tallies = tallies, .src = src, .si = si, .block = b };
            try out.feature(blockFeature(blk.kind), blk.span.start, blk.span.end);
            switch (blk.kind) {
                .code, .comment, .html => continue,
                else => {},
            }
            while (next_inline < src.inlines.len and src.inlines[next_inline].block == b) : (next_inline += 1) {
                const il = src.inlines[next_inline];
                if (inlineFeature(il.kind)) |f| try out.feature(f, il.start, il.end);
            }
            try emphasisSpans(src.mask, blk.span.start, blk.span.end, &out);
            if (blk.kind == .paragraph or blk.kind == .blockquote or blk.kind == .list_item) {
                // A hard break ends a line that is not the block's last with
                // two or more spaces or a backslash.
                var pos: usize = blk.span.start;
                while (std.mem.indexOfScalarPos(u8, bytes[0..blk.span.end], pos, '\n')) |nl| : (pos = nl + 1) {
                    const line = std.mem.trimEnd(u8, bytes[pos..nl], "\r");
                    const trimmed = std.mem.trimEnd(u8, line, " ");
                    if (line.len - trimmed.len >= 2) {
                        try out.feature(.@"inline.hard_break", pos + trimmed.len, pos + line.len);
                    } else if (std.mem.endsWith(u8, line, "\\")) try out.feature(.@"inline.hard_break", pos + line.len - 1, pos + line.len);
                }
            }
        }
    }
    const rows = try scanned.sorted(gpa);
    var findings: std.ArrayList(Finding) = .empty;
    for (features, tallies) |f, *t| {
        if (!p.features.contains(f)) continue;
        std.mem.sort(Occurrence, t.occurrences.items, {}, lessOccurrence);
        try findings.append(gpa, try inventoryFinding(ctx, .feature, @tagName(f), t, rows));
    }
    return .{ .findings = findings.items, .candidates = findings.items.len };
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

pub const Result = struct {
    indexes: indexes.Indexes,
    /// Parallel to `pack.rules`.
    rules: []const RuleResult,
};

/// Plan and build the shared indexes once, then run every rule over them.
pub fn run(gpa: std.mem.Allocator, cat: *const catalog.Catalog, pack: *const rulepack.Pack) !Result {
    var rec: run_cost.Recorder = .{};
    return runRecorded(gpa, cat, pack, &rec);
}

/// `run`, recording each index build and rule into `rec`.
pub fn runRecorded(gpa: std.mem.Allocator, cat: *const catalog.Catalog, pack: *const rulepack.Pack, rec: *run_cost.Recorder) !Result {
    const idx = try indexes.build(gpa, cat, indexes.plan(pack.rules, pack.populations.len > 0), pack.populations, rec);
    const ctx: Context = .{ .gpa = gpa, .cat = cat, .idx = &idx };
    const results = try gpa.alloc(RuleResult, pack.rules.len);
    for (pack.rules, results) |*rule, *r| {
        const mark = rec.begin();
        defer rec.endModule(mark, "rule", rule.id, rule.module().name()) catch {};
        var rule_ctx = ctx;
        const exclusions = try resolveExclusions(gpa, cat, &rule.scope);
        rule_ctx.excluded = exclusions.excluded;
        r.* = try runRule(&rule_ctx, rule);
        r.excluded_sources = exclusions.count;
        r.stale_exclusions = exclusions.stale;
    }
    return .{ .indexes = idx, .rules = results };
}

const Exclusions = struct { excluded: []const bool = &.{}, count: u64 = 0, stale: []const []const u8 = &.{} };

fn sortedContains(list: []const []const u8, s: []const u8) ?usize {
    return std.sort.binarySearch([]const u8, list, s, struct {
        fn order(key: []const u8, item: []const u8) std.math.Order {
            return std.mem.order(u8, key, item);
        }
    }.order);
}

/// Match a rule's exclusions against every catalog entry: a path matches
/// the entry's content-root-relative path, a record matches its id.
fn resolveExclusions(gpa: std.mem.Allocator, cat: *const catalog.Catalog, scope: *const rulepack.Scope) !Exclusions {
    if (scope.exclude_paths.len == 0 and scope.exclude_records.len == 0) return .{};
    const excluded = try gpa.alloc(bool, cat.entries.len);
    const path_hit = try gpa.alloc(bool, scope.exclude_paths.len);
    const record_hit = try gpa.alloc(bool, scope.exclude_records.len);
    @memset(path_hit, false);
    @memset(record_hit, false);
    var count: u64 = 0;
    for (cat.entries, excluded) |e, *x| {
        x.* = false;
        if (sortedContains(scope.exclude_paths, e.path)) |i| {
            path_hit[i] = true;
            x.* = true;
        }
        if (e.id) |id| if (sortedContains(scope.exclude_records, id)) |i| {
            record_hit[i] = true;
            x.* = true;
        };
        if (x.*) count += 1;
    }
    var stale: std.ArrayList([]const u8) = .empty;
    for (scope.exclude_paths, path_hit) |p, hit| if (!hit) try stale.append(gpa, p);
    for (scope.exclude_records, record_hit) |p, hit| if (!hit) try stale.append(gpa, p);
    return .{ .excluded = excluded, .count = count, .stale = stale.items };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const TestSource = struct { path: []const u8, data: []const u8 };

fn testCatalog(a: std.mem.Allocator, sources: []const TestSource) !catalog.Catalog {
    const entries = try a.alloc(catalog.Entry, sources.len);
    for (sources, entries) |s, *e| {
        const slash = std.mem.indexOfScalar(u8, s.path, '/');
        e.* = .{ .path = s.path, .collection = if (slash) |i| s.path[0..i] else "", .status = .inspectable, .bytes = s.data };
    }
    return .{ .entries = entries, .skipped = &.{}, .discovered = sources.len, .discovery_truncated = false, .corpus_truncated = false };
}

fn testPack(a: std.mem.Allocator, rules_json: []const u8) !rulepack.Pack {
    var diag: rulepack.Diagnostic = .{};
    const json = try std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"pack_id\":\"t\",\"pack_version\":\"1\",\"rules\":[{s}]}}", .{rules_json});
    return rulepack.parse(a, json, &diag) catch |err| {
        std.debug.print("{s}\n", .{try diag.render(a)});
        return err;
    };
}

fn occText(cat: *const catalog.Catalog, o: Occurrence) []const u8 {
    return cat.entries[o.source].bytes[o.start..o.end];
}

const aphorisms = [_]TestSource{
    .{ .path = "aphorisms/a.md", .data = "# A\n\nRoot cause reassigned. **The system kept the ritual and misplaced the function.**\n\nEvidence reviewed. The record now *looks* official.\n" },
    .{ .path = "aphorisms/b.md", .data = "# B\n\nAll causes excluded. **The system kept the ritual and misplaced the function.**\n\nNothing was resolved. The record now looks official.\n" },
    .{ .path = "aphorisms/c.md", .data = "# C\n\nThe system kept the ritual and misplaced the function. Then it rained.\n\n```\nThe system kept the ritual and misplaced the function.\n```\n" },
};

test "repeated sentences find generic aphorism endings with exact locations" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &aphorisms);
    const pack = try testPack(a,
        \\{"id":"endings","module":"text.repeated-sentences","module_version":1,"params":{"position":"block_final"}},
        \\{"id":"anywhere","module":"text.repeated-sentences","module_version":1,"params":{"min_records":3}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 1), result.indexes.builds.get(.sentences));
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.passages));

    const endings = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 2), endings.len);
    // Equal record and occurrence counts order by subject bytes.
    try std.testing.expectEqualStrings("The record now looks official.", endings[0].subject);
    try std.testing.expectEqualStrings("The record now *looks* official.", occText(&cat, endings[0].occurrences[0]));
    try std.testing.expectEqualStrings("The system kept the ritual and misplaced the function.", endings[1].subject);
    try std.testing.expectEqual(@as(u64, 2), endings[1].record_count);
    try std.testing.expectEqualStrings("**The system kept the ritual and misplaced the function.**", occText(&cat, endings[1].occurrences[0]));
    try std.testing.expectEqual(@as(u32, 3), endings[1].occurrences[0].line_start);
    try std.testing.expectEqual(@as(u32, 24), endings[1].occurrences[0].column);

    // Any position: the third record's non-final copy counts; the copy in a
    // code fence never does.
    const anywhere = result.rules[1].findings;
    try std.testing.expectEqual(@as(usize, 1), anywhere.len);
    try std.testing.expectEqual(@as(u64, 3), anywhere[0].occurrence_count);
    try std.testing.expectEqualStrings("aphorisms/c.md", cat.entries[anywhere[0].occurrences[2].source].path);
}

test "exact duplicate passages find cross-record verse" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const verse = "The desk lamp was moved to the right,  \nWhich triggered an audit by night.  \nThe shadows were mapped.";
    const cat = try testCatalog(a, &.{
        .{ .path = "haikus/one.md", .data = "Intro.\n\n" ++ verse ++ "\n" },
        .{ .path = "lorelog/two.md", .data = "# Log\n\n> quoted, not exact\n\n" ++ verse ++ "\r\n\nTail.\n" },
        .{ .path = "lorelog/three.md", .data = verse ++ "\nextra line\n" },
    });
    const pack = try testPack(a,
        \\{"id":"verse","module":"text.exact-duplicate-passages","module_version":1,"params":{"min_lines":3}}
    );
    const result = try run(a, &cat, &pack);
    const f = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 1), f.len);
    try std.testing.expectEqual(@as(u64, 2), f[0].record_count);
    try std.testing.expectEqualStrings("haikus/one.md", cat.entries[f[0].occurrences[0].source].path);
    try std.testing.expectEqual(@as(u32, 3), f[0].occurrences[0].line_start);
    try std.testing.expectEqual(@as(u32, 5), f[0].occurrences[0].line_end);
    try std.testing.expectEqual(@as(u32, 5), f[0].occurrences[1].line_start);
    try std.testing.expectEqual(@as(u64, 2), f[0].measurements[2].value); // collections
}

test "literal inventory maps containment vocabulary with word boundaries" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "lorelog/a.md", .data = "Containment held. It was contained\u{2014}barely. Uncontained `containment` noise.\n" },
        .{ .path = "mascots/b.md", .data = "The containment protocol.\n\n    containment in code\n" },
        .{ .path = "posts/c.md", .data = "Nothing here.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"vocab","module":"text.literal-inventory","module_version":1,"params":{"literals":["containment","contained","quarantine"]}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.sentences));
    const f = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 2), f.len);
    try std.testing.expectEqualStrings("contained", f[0].subject);
    try std.testing.expectEqual(@as(u64, 1), f[0].occurrence_count);
    try std.testing.expectEqualStrings("containment", f[1].subject);
    try std.testing.expectEqual(@as(u64, 2), f[1].occurrence_count);
    try std.testing.expectEqualStrings("Containment", occText(&cat, f[1].occurrences[0]));
    try std.testing.expectEqual(@as(usize, 3), f[1].by_collection.len);
    try std.testing.expectEqualStrings("posts", f[1].by_collection[2].collection);
    try std.testing.expectEqual(@as(u64, 0), f[1].by_collection[2].occurrences);
}

test "punctuation inventory reports em dash distribution per collection" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "haikus/a.md", .data = "Wind\u{2014}rain\u{2014}dusk.\n" },
        .{ .path = "lorelog/b.md", .data = "Plain prose; no dash.\n\n<!-- \u{2014} hidden -->\n" },
    });
    const pack = try testPack(a,
        \\{"id":"dash","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["\u2014",";"]}}
    );
    const result = try run(a, &cat, &pack);
    const f = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 2), f.len);
    try std.testing.expectEqualStrings(";", f[0].subject);
    try std.testing.expectEqualStrings("\u{2014}", f[1].subject);
    try std.testing.expectEqual(@as(u64, 2), f[1].occurrence_count);
    try std.testing.expectEqual(@as(u32, 5), f[1].occurrences[0].column);
    try std.testing.expectEqualStrings("haikus", f[1].by_collection[0].collection);
    try std.testing.expectEqual(@as(u64, 2), f[1].by_collection[0].occurrences);
    try std.testing.expectEqual(@as(u64, 0), f[1].by_collection[1].occurrences);
    try std.testing.expectEqual(@as(u64, 19), f[1].by_collection[0].inspected_bytes);
    try std.testing.expectEqual(@as(u64, 21), f[1].by_collection[1].inspected_bytes);
    try std.testing.expectEqual(@as(u64, 2 * 1_000_000 / (19 + 21)), f[1].measurements[3].value);
}

test "occurrence lists are capped while counts stay exact" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const many = try a.alloc(u8, (max_occurrences_per_finding + 50) * 2);
    for (0..max_occurrences_per_finding + 50) |i| @memcpy(many[i * 2 ..][0..2], "; ");
    const cat = try testCatalog(a, &.{.{ .path = "x/a.md", .data = many }});
    const pack = try testPack(a,
        \\{"id":"semi","module":"text.punctuation-inventory","module_version":1,"params":{"characters":[";"]}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u64, max_occurrences_per_finding + 50), result.rules[0].findings[0].occurrence_count);
    try std.testing.expectEqual(max_occurrences_per_finding, result.rules[0].findings[0].occurrences.len);
}

test "scope filters collections and block kinds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &aphorisms);
    const pack = try testPack(a,
        \\{"id":"code-only","module":"text.repeated-sentences","module_version":1,"scope":{"blocks":["code","paragraph"],"collections":["aphorisms"]},"params":{"min_records":1,"min_occurrences":2,"position":"block_final"}},
        \\{"id":"elsewhere","module":"text.repeated-sentences","module_version":1,"scope":{"collections":["mascots"]}}
    );
    const result = try run(a, &cat, &pack);
    var saw_code = false;
    for (result.rules[0].findings[0].occurrences) |o| {
        if (result.indexes.sources[o.source].inspection.?.blocks[o.block].kind == .code) saw_code = true;
    }
    try std.testing.expect(saw_code);
    try std.testing.expectEqual(@as(usize, 0), result.rules[1].findings.len);
}

test "section fingerprints group records by heading outline" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "mascots/a.md", .data = "# A\n\n## Image\n\nx\n\n## Aphorisms {#aph-2}\n\ny\n\n### A\n\n## Haiku Log\n" },
        .{ .path = "mascots/b.md", .data = "# B\n\n## Image\n\n## Aphorisms\n\n## Haiku Log\n" },
        .{ .path = "mascots/c.md", .data = "# C\n\n## Image\n\n## Biography\n\n## Haiku Log\n" },
        .{ .path = "posts/d.md", .data = "No headings.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"titled","module":"structure.section-fingerprints","module_version":1},
        \\{"id":"shape","module":"structure.section-fingerprints","module_version":1,"params":{"titles":false,"min_records":3}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.content_mask));
    const titled = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 1), titled.len);
    try std.testing.expectEqualStrings("## Image\n## Aphorisms\n## Haiku Log", titled[0].subject);
    try std.testing.expectEqual(@as(u64, 2), titled[0].record_count);
    try std.testing.expectEqual(@as(u32, 3), titled[0].occurrences[0].line_start);
    try std.testing.expectEqual(@as(u32, 13), titled[0].occurrences[0].line_end);
    const shape = result.rules[1].findings;
    try std.testing.expectEqual(@as(usize, 1), shape.len);
    try std.testing.expectEqualStrings("##\n##\n##", shape[0].subject);
    try std.testing.expectEqual(@as(u64, 3), shape[0].record_count);
}

/// Bytes of `piece` repeated `n` times.
fn repeat(a: std.mem.Allocator, piece: []const u8, n: usize) ![]const u8 {
    const out = try a.alloc(u8, piece.len * n);
    for (0..n) |i| @memcpy(out[i * piece.len ..][0..piece.len], piece);
    return out;
}

test "adversarial fanout, long lines, and malformed sources finish within documented bounds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;

    // 20 sources each repeat one two-line passage 5,000 times: 100,000
    // occurrences of one passage and of its sentences. One source is a
    // single 1 MiB line with 170,000 semicolons. The rest are malformed:
    // an unclosed fence, more blocks and headings than the per-source
    // bounds, NUL bytes, deep quote nesting, and unmatched inline openers.
    const fanout_sources = 20;
    const copies = 5_000;
    var sources: std.ArrayList(TestSource) = .empty;
    const passage = try repeat(a, "Same line one\nSame line two. Again here now.\n\n", copies);
    for (0..fanout_sources) |i| try sources.append(a, .{ .path = try std.fmt.allocPrint(a, "fanout/{d:0>3}.md", .{i}), .data = passage });
    try sources.append(a, .{ .path = "long/line.md", .data = try repeat(a, "word; ", 170_000) });
    try sources.append(a, .{ .path = "malformed/blocks.md", .data = try repeat(a, "x\n\n", inspect.max_blocks_per_source + 100) });
    try sources.append(a, .{ .path = "malformed/fence.md", .data = "Prose.\n\n```\nnever closed\n" });
    try sources.append(a, .{ .path = "malformed/headings.md", .data = try repeat(a, "## Same\n", inspect.max_sections_per_source + 100) });
    try sources.append(a, .{ .path = "malformed/inline.md", .data = try std.mem.concat(a, u8, &.{ try repeat(a, "[", 50_000), try repeat(a, "`", 50_000), try repeat(a, "<a", 20_000), "\n" }) });
    try sources.append(a, .{ .path = "malformed/nul.md", .data = "Nul \x00 byte. Same line one\n" });
    try sources.append(a, .{ .path = "malformed/quotes.md", .data = try std.mem.concat(a, u8, &.{ try repeat(a, ">", 100_000), " deep\n" }) });
    const cat = try testCatalog(a, sources.items);
    const pack = try testPack(a,
        \\{"id":"passages","module":"text.exact-duplicate-passages","module_version":1},
        \\{"id":"sentences","module":"text.repeated-sentences","module_version":1,"params":{"min_words":3}},
        \\{"id":"semicolons","module":"text.punctuation-inventory","module_version":1,"params":{"characters":[";"]}},
        \\{"id":"same","module":"text.literal-inventory","module_version":1,"params":{"literals":["same"]}},
        \\{"id":"outlines","module":"structure.section-fingerprints","module_version":1},
        \\{"id":"phrases","module":"text.phrase-frequency","module_version":1},
        \\{"id":"near","module":"text.near-duplicate-passages","module_version":1,"params":{"min_words":4}},
        \\{"id":"placeholders","module":"text.placeholder-literals","module_version":1}
    );

    var counter: run_cost.Counter = .{ .child = a };
    var rec: run_cost.Recorder = .init(io, a);
    rec.counter = &counter;
    const result = try runRecorded(counter.allocator(), &cat, &pack, &rec);

    const passages = result.rules[0].findings;
    try std.testing.expectEqual(@as(usize, 1), passages.len);
    try std.testing.expectEqual(@as(u64, fanout_sources * copies), passages[0].occurrence_count);
    try std.testing.expectEqual(max_occurrences_per_finding, passages[0].occurrences.len);
    try std.testing.expectEqual(@as(u64, fanout_sources), passages[0].record_count);
    try std.testing.expectEqual(@as(u64, 1), passages[0].measurements[2].value);
    try std.testing.expectEqual(@as(u64, 170_000), result.rules[2].findings[0].occurrence_count);
    try std.testing.expectEqual(max_occurrences_per_finding, result.rules[2].findings[0].occurrences.len);
    const blocks = result.indexes.sources[fanout_sources + 1].inspection.?;
    try std.testing.expect(blocks.issues.contains(.block_limit));
    try std.testing.expectEqual(inspect.max_blocks_per_source, blocks.blocks.len);
    try std.testing.expect(result.indexes.sources[fanout_sources + 2].inspection.?.issues.contains(.unclosed_fence));
    try std.testing.expect(result.indexes.sources[fanout_sources + 3].inspection.?.issues.contains(.section_limit));
    // The top trigram is also in the NUL source; it lists 500 occurrences.
    try std.testing.expectEqualStrings("same line one", result.rules[5].findings[0].subject);
    try std.testing.expectEqual(@as(u64, fanout_sources * copies + 1), result.rules[5].findings[0].occurrence_count);
    try std.testing.expectEqual(max_occurrences_per_finding, result.rules[5].findings[0].occurrences.len);
    // Identical passages are one text, so no pair forms; the long line is
    // too long to compare and says so.
    try std.testing.expectEqual(@as(usize, 0), result.rules[6].findings.len);
    try std.testing.expectEqualStrings("max_passage_words", result.rules[6].limits[0].bound);

    // Rule memory is bounded by groups and listed occurrences, never by
    // occurrence fanout: 100,000 occurrences would need about 2.8 MB.
    var total_ns: u64 = 0;
    for (rec.phases.items) |p| {
        total_ns += p.wall_ns;
        if (util.eql(p.kind, "rule")) try std.testing.expect(p.alloc_bytes < 1024 * 1024);
    }
    try std.testing.expect(total_ns < 60 * std.time.ns_per_s);
    try std.testing.expect(counter.requested < 512 * 1024 * 1024);
}

test "no Unicode normalization: composed and decomposed text stay distinct" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nfc = "The caf\u{e9} kept the ledger open.";
    const nfd = "The cafe\u{301} kept the ledger open.";
    const cat = try testCatalog(a, &.{
        .{ .path = "x/a.md", .data = nfc ++ "\n" },
        .{ .path = "x/b.md", .data = nfc ++ "\n" },
        .{ .path = "x/c.md", .data = nfd ++ "\n" },
        .{ .path = "x/d.md", .data = "THE CAF\u{c9} KEPT THE LEDGER OPEN.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"s","module":"text.repeated-sentences","module_version":1,"params":{"case_sensitive":false,"min_records":1}}
    );
    const f = (try run(a, &cat, &pack)).rules[0].findings;
    // ASCII case folds; the precomposed and decomposed forms and the
    // non-ASCII capital never join the group.
    try std.testing.expectEqual(@as(usize, 1), f.len);
    try std.testing.expectEqualStrings("the caf\u{e9} kept the ledger open.", f[0].subject);
    try std.testing.expectEqual(@as(u64, 2), f[0].occurrence_count);
}

test "phrase frequency counts word n-grams within sentences with a distribution" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "lorelog/a.md", .data = "The file was closed. The File Was closed again.\n\n`the file was` in code\n" },
        .{ .path = "lorelog/b.md", .data = "Somehow the file was\nreopened. File was. Closed.\n" },
        .{ .path = "posts/c.md", .data = "Nothing like that here at all.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"tri","module":"text.phrase-frequency","module_version":1,"params":{"n":3,"min_occurrences":2}},
        \\{"id":"cased","module":"text.phrase-frequency","module_version":1,"params":{"n":3,"min_occurrences":2,"min_records":1,"case_sensitive":true}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 1), result.indexes.builds.get(.words));
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.sentences));
    const f = result.rules[0].findings;
    // "the file was" crosses a line break in b.md but never a sentence
    // break; "file was closed" appears in one record only.
    try std.testing.expectEqual(@as(usize, 1), f.len);
    try std.testing.expectEqualStrings("the file was", f[0].subject);
    try std.testing.expectEqual(@as(u64, 3), f[0].occurrence_count);
    try std.testing.expectEqual(@as(u64, 2), f[0].record_count);
    try std.testing.expectEqualStrings("The File Was", occText(&cat, f[0].occurrences[1]));
    const o = f[0].occurrences[2];
    try std.testing.expectEqualStrings("the file was", occText(&cat, o));
    try std.testing.expectEqual(@as(u32, 1), o.line_start);
    try std.testing.expectEqual(@as(u32, 9), o.column);
    try std.testing.expectEqualStrings("collections", f[0].measurements[2].name);
    try std.testing.expectEqual(@as(u64, 1), f[0].measurements[2].value);
    try std.testing.expectEqual(@as(usize, 2), f[0].by_collection.len);
    try std.testing.expectEqual(@as(u64, 0), f[0].by_collection[1].occurrences);
    // Case-sensitive keys split all three copies apart.
    try std.testing.expectEqual(@as(usize, 0), result.rules[1].findings.len);
    try std.testing.expectEqual(@as(usize, 0), result.rules[0].limits.len);
}

test "phrase frequency admits a bounded number of distinct phrases and says so" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var text: std.ArrayList(u8) = .empty;
    for (0..2_000) |i| try text.print(a, "w{d} ", .{i});
    const cat = try testCatalog(a, &.{ .{ .path = "x/a.md", .data = text.items }, .{ .path = "x/b.md", .data = "w1 w2 w3\n" } });
    const pack = try testPack(a,
        \\{"id":"bi","module":"text.phrase-frequency","module_version":1,"params":{"n":2,"min_occurrences":2}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(usize, 2), result.rules[0].findings.len);
    try std.testing.expectEqualStrings("w1 w2", result.rules[0].findings[0].subject);
}

test "placeholder literals find markers, template tokens, and bracket placeholders" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "posts/a.md", .data = "TODO: finish. Todo is fine. TODOS too. Lorem ipsum dolor.\n\nHello {{ name }} and [INSERT NAME] and [TK]\n" },
        .{ .path = "posts/b.md", .data = "A [link](x) and [x] box and [Citation needed]. FIXME\n\n```\nTODO in code\n```\n\nSee XREF-1.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"ph","module":"text.placeholder-literals","module_version":1,"params":{"literals":["XREF-"]}},
        \\{"id":"only-todo","module":"text.placeholder-literals","module_version":1,"params":{"classes":["todo_markers"],"min_records":2}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.words));
    var subjects: std.ArrayList(u8) = .empty;
    for (result.rules[0].findings) |f| try subjects.print(a, "{s}|", .{f.subject});
    try std.testing.expectEqualStrings("FIXME|Lorem ipsum|TODO|XREF-|[Citation needed]|[INSERT NAME]|[TK]|{{ name }}|", subjects.items);
    const todo = result.rules[0].findings[2];
    try std.testing.expectEqual(@as(u64, 1), todo.occurrence_count);
    try std.testing.expectEqual(@as(u32, 1), todo.occurrences[0].column);
    try std.testing.expectEqualStrings("occurrences,records,collections,bytes", blk: {
        var names: std.ArrayList(u8) = .empty;
        for (todo.measurements, 0..) |m, i| try names.print(a, "{s}{s}", .{ if (i > 0) "," else "", m.name });
        break :blk names.items;
    });
    try std.testing.expectEqual(@as(usize, 0), result.rules[1].findings.len);
}

test "near-duplicate passages pair similar texts with measured shared spans" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = "The ledger lists every intake by hand, one line per visitor, and nothing in the ledger is ever erased or corrected after the night shift closes it.";
    const edited = "The ledger lists every intake by hand, one line per visitor, and nothing in the ledger is ever erased or amended after the night shift closes it.";
    const cat = try testCatalog(a, &.{
        .{ .path = "notes/a.md", .data = base ++ "\n\nUnrelated words that share nothing whatsoever with any other passage here today.\n" },
        .{ .path = "notes/b.md", .data = edited ++ "\n" },
        .{ .path = "notes/c.md", .data = "# Copy\n\n" ++ base ++ "\n" },
        .{ .path = "notes/d.md", .data = edited ++ "\n\n" ++ edited ++ "\n" },
    });
    const pack = try testPack(a,
        \\{"id":"near","module":"text.near-duplicate-passages","module_version":1},
        \\{"id":"strict","module":"text.near-duplicate-passages","module_version":1,"params":{"min_similarity":95}}
    );
    const result = try run(a, &cat, &pack);
    const f = result.rules[0].findings;
    // Exact copies are one text; the pair is the two distinct texts.
    try std.testing.expectEqual(@as(usize, 1), f.len);
    try std.testing.expectEqual(SubjectKind.passage_pair, f[0].subject_kind);
    try std.testing.expect(std.mem.indexOf(u8, f[0].subject, "amended after the night shift closes it\n\u{2248}\nthe ledger lists") != null);
    try std.testing.expectEqual(@as(u64, 5), f[0].occurrence_count);
    try std.testing.expectEqual(@as(u64, 4), f[0].record_count);
    // 27 words, 24 shingles each; the one changed word removes 4 shingles
    // from each side: 20 shared of 28 in the union.
    try std.testing.expectEqualStrings("shared_shingles", f[0].measurements[6].name);
    try std.testing.expectEqual(@as(u64, 20), f[0].measurements[6].value);
    try std.testing.expectEqual(@as(u64, 20 * 100 / 28), f[0].measurements[7].value);
    // Each side has two shared runs around the changed word.
    try std.testing.expectEqual(@as(u64, 4), f[0].match_count);
    try std.testing.expectEqualStrings("The ledger lists every intake by hand, one line per visitor, and nothing in the ledger is ever erased or", occText(&cat, f[0].matches[0].span));
    try std.testing.expectEqualStrings("after the night shift closes it", occText(&cat, f[0].matches[1].span));
    try std.testing.expectEqual(@as(u32, 20), f[0].matches[0].words);
    try std.testing.expectEqual(@as(usize, 0), result.rules[1].findings.len);
    try std.testing.expectEqual(@as(usize, 0), result.rules[0].limits.len);
}

test "near-duplicate candidate generation skips boilerplate buckets and reports it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 100 distinct passages share one twelve-word prefix: every bucket of
    // the prefix's shingles holds 100 texts, over the cap, so no pair is
    // compared and the skipped buckets are reported.
    var sources: std.ArrayList(TestSource) = .empty;
    for (0..100) |i| try sources.append(a, .{
        .path = try std.fmt.allocPrint(a, "x/{d:0>3}.md", .{i}),
        .data = try std.fmt.allocPrint(a, "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu unique{d}a unique{d}b unique{d}c\n", .{ i, i, i }),
    });
    const cat = try testCatalog(a, sources.items);
    const pack = try testPack(a,
        \\{"id":"near","module":"text.near-duplicate-passages","module_version":1,"params":{"min_similarity":10}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqualStrings("max_bucket_texts", result.rules[0].limits[0].bound);
    try std.testing.expect(result.rules[0].limits[0].count > 0);
}

test "link inventory groups targets as written with a count per kind" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "notes/a.md", .data = "See [the roster](../r.md) and ![s](s.png) and <https://e.com/x> and [[notes/B|b]].\n\n`[not](a.md)`\n" },
        .{ .path = "notes/b.md", .data = "Again [roster](../r.md) and [desk][d] and [d][].\n\n[d]: https://e.com/desk\n" },
    });
    const pack = try testPack(a,
        \\{"id":"links","module":"text.link-inventory","module_version":1},
        \\{"id":"images","module":"text.link-inventory","module_version":1,"params":{"kinds":["image"]}}
    );
    const result = try run(a, &cat, &pack);
    try std.testing.expectEqual(@as(u32, 1), result.indexes.builds.get(.inlines));
    try std.testing.expectEqual(@as(u32, 0), result.indexes.builds.get(.content_mask));
    var subjects: std.ArrayList(u8) = .empty;
    for (result.rules[0].findings) |f| try subjects.print(a, "{s}={d}|", .{ f.subject, f.occurrence_count });
    try std.testing.expectEqualStrings("../r.md=2|d=2|https://e.com/desk=1|https://e.com/x=1|notes/B=1|s.png=1|", subjects.items);
    const roster = result.rules[0].findings[0];
    try std.testing.expectEqualStrings("[the roster](../r.md)", occText(&cat, roster.occurrences[0]));
    try std.testing.expectEqualStrings("link", roster.measurements[4].name);
    try std.testing.expectEqual(@as(u64, 2), roster.measurements[4].value);
    try std.testing.expectEqualStrings("reference_link", result.rules[0].findings[1].measurements[8].name);
    try std.testing.expectEqual(@as(u64, 2), result.rules[0].findings[1].measurements[8].value);
    try std.testing.expectEqualStrings("![s](s.png)", occText(&cat, result.rules[1].findings[0].occurrences[0]));
    try std.testing.expectEqual(@as(usize, 5), result.rules[1].findings[0].measurements.len);
}

test "formatting composition counts blocks and inline formatting per collection" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try testCatalog(a, &.{
        .{ .path = "notes/a.md", .data = "# T\n\n*One* and **two** and ***three*** and ~~gone~~ and snake_case_word.  \nNext `code` [l](x).\n\n- item\n" },
        .{ .path = "posts/b.md", .data = "Plain * not emphasis * here.\n" },
    });
    const pack = try testPack(a,
        \\{"id":"fmt","module":"structure.formatting-composition","module_version":1,"scope":{"blocks":["heading","paragraph","list_item"]}}
    );
    const result = try run(a, &cat, &pack);
    var counts: std.ArrayList(u8) = .empty;
    for (result.rules[0].findings) |f| {
        if (f.occurrence_count > 0) try counts.print(a, "{s}={d} ", .{ f.subject, f.occurrence_count });
    }
    try std.testing.expectEqualStrings("block.paragraph=2 block.heading=1 block.list_item=1 inline.emphasis=2 inline.strong=2 inline.strikethrough=1 inline.code_span=1 inline.link=1 inline.hard_break=1 ", counts.items);
    const f = result.rules[0].findings;
    try std.testing.expectEqual(std.meta.tags(rulepack.Feature).len, f.len);
    try std.testing.expectEqualStrings("***three***", occText(&cat, f[@backingInt(rulepack.Feature.@"inline.emphasis")].occurrences[1]));
    try std.testing.expectEqualStrings("notes", f[0].by_collection[0].collection);
    try std.testing.expectEqual(@as(u64, 1), f[0].by_collection[1].occurrences);
}
