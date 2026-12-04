//! Demand-driven shared indexes for the generic audit.
//!
//! Each native module declares the indexes it reads. The planner takes the
//! union over the selected rules, closes it under index dependencies, and
//! the builder constructs every planned index exactly once for the whole
//! corpus. Rules then share those indexes; nothing a pack does not need is
//! built. Indexes are scope-independent: rules filter by collection and
//! block kind when they read them.

const std = @import("std");
const catalog = @import("catalog.zig");
const inspect = @import("inspect.zig");
const run_cost = @import("run_cost.zig");
const rulepack = @import("rulepack.zig");
const populations = @import("populations.zig");

pub const IndexKind = enum {
    /// Inspection blocks and sections per source.
    blocks,
    /// Offset-preserving prose mask per source.
    content_mask,
    /// Multi-line blocks with exact normalized text.
    passages,
    /// Sentences segmented from the content mask.
    sentences,
    /// Declared logical populations, resolved and aligned.
    populations,
    /// Word tokens of the content mask, with a line-start table.
    words,
    /// Inline constructs (links, code spans, inline HTML) per source.
    inlines,

    fn dependencies(self: IndexKind) []const IndexKind {
        return switch (self) {
            .blocks => &.{},
            .content_mask, .passages, .populations, .inlines => &.{.blocks},
            .sentences, .words => &.{.content_mask},
        };
    }
};

pub const Plan = std.EnumSet(IndexKind);

pub fn moduleRequires(module: rulepack.ModuleId) []const IndexKind {
    return switch (module) {
        .exact_duplicate_passages => &.{.passages},
        .repeated_sentences => &.{.sentences},
        .literal_inventory, .punctuation_inventory => &.{.content_mask},
        .companion_copies => &.{.populations},
        .section_fingerprints => &.{.blocks},
        .phrase_frequency, .near_duplicate_passages => &.{.words},
        .placeholder_literals => &.{.content_mask},
        .link_inventory => &.{.inlines},
        .formatting_composition => &.{ .content_mask, .inlines },
    };
}

/// Union of the indexes the pack's rules need, closed under dependencies.
/// Declared populations are always resolved: every finding's occurrences
/// carry their memberships.
pub fn plan(rules: []const rulepack.Rule, declares_populations: bool) Plan {
    var p: Plan = .empty;
    for (rules) |*rule| {
        for (moduleRequires(rule.module())) |kind| addWithDependencies(&p, kind);
    }
    if (declares_populations) addWithDependencies(&p, .populations);
    return p;
}

/// Per planned index, in build order: its constructions in `idx` and how
/// many rules read it, directly or through an index built from it. Proves
/// that rules sharing an index share one construction.
pub fn uses(gpa: std.mem.Allocator, rules: []const rulepack.Rule, idx: *const Indexes) ![]const run_cost.IndexUse {
    var out: std.ArrayList(run_cost.IndexUse) = .empty;
    for (build_order) |kind| {
        if (!idx.plan.contains(kind)) continue;
        var consumers: u32 = 0;
        for (rules) |*rule| {
            if (plan(&.{rule.*}, false).contains(kind)) consumers += 1;
        }
        try out.append(gpa, .{ .name = @tagName(kind), .builds = idx.builds.get(kind), .consumers = consumers });
    }
    return out.items;
}

fn addWithDependencies(p: *Plan, kind: IndexKind) void {
    if (p.contains(kind)) return;
    p.insert(kind);
    for (kind.dependencies()) |dep| addWithDependencies(p, dep);
}

/// Build order: every index after its dependencies.
pub const build_order = [_]IndexKind{ .blocks, .content_mask, .passages, .sentences, .populations, .words, .inlines };

comptime {
    for (build_order, 0..) |kind, i| {
        for (kind.dependencies()) |dep| {
            if (std.mem.indexOfScalar(IndexKind, build_order[0..i], dep) == null) @compileError("index build order violates a dependency");
        }
    }
}

/// Sentences longer than this are not indexed (they are not meaningful
/// repetition candidates, and the bound keeps keys small).
pub const max_sentence_bytes: usize = 1024;

pub const Passage = struct {
    block: u32,
    line_count: u32,
    /// Original block bytes with `\r` removed and trailing spaces/tabs
    /// trimmed from every line. Leading indentation is kept.
    key: []const u8,
};

pub const Sentence = struct {
    block: u32,
    start: u32,
    end: u32,
    line_start: u32,
    line_end: u32,
    column: u32,
    words: u32,
    block_final: bool,
    /// Masked sentence text with whitespace runs collapsed to one space.
    key: []const u8,
};

/// One word of the content mask: a maximal run of word scalars (see
/// `isWordScalar`), where a single `'` or U+2019 between two word scalars
/// stays inside the word.
pub const Word = struct {
    start: u32,
    end: u32,
    block: u32,
    /// The word opens its block, or a sentence terminator (`.`, `!`, `?`,
    /// U+2026) lies between it and the previous word. Phrases never span
    /// such a break.
    break_before: bool,
};

/// Words indexed per source. Later words are not indexed, and the source
/// counts as truncated for every rule that reads words.
pub const max_words_per_source: usize = 250_000;

pub const SourceIndex = struct {
    inspection: ?inspect.Inspection = null,
    mask: []const u8 = "",
    passages: []const Passage = &.{},
    sentences: []const Sentence = &.{},
    words: []const Word = &.{},
    words_truncated: bool = false,
    inlines: []const inspect.Inline = &.{},
    /// Byte offset of every line start, for O(log n) line and column
    /// lookups that never rescan a long line. Built with `words`.
    line_starts: []const u32 = &.{},

    /// 1-based line and byte column of `offset`.
    pub fn lineColumn(self: *const SourceIndex, offset: u32) struct { line: u32, column: u32 } {
        var lo: usize = 0;
        var hi: usize = self.line_starts.len;
        while (hi - lo > 1) {
            const mid = (lo + hi) / 2;
            if (self.line_starts[mid] <= offset) lo = mid else hi = mid;
        }
        return .{ .line = @intCast(lo + 1), .column = offset - self.line_starts[lo] + 1 };
    }
};

pub const Indexes = struct {
    plan: Plan,
    /// Parallel to `catalog.entries`; only inspectable entries carry data.
    sources: []const SourceIndex,
    /// How many corpus-wide builds each index had: 1 if planned, else 0.
    builds: std.EnumArray(IndexKind, u32),
    populations: populations.Index = .{},
};

pub fn build(gpa: std.mem.Allocator, cat: *const catalog.Catalog, p: Plan, decls: []const rulepack.PopulationDecl, rec: *run_cost.Recorder) !Indexes {
    const sources = try gpa.alloc(SourceIndex, cat.entries.len);
    @memset(sources, .{});
    var builds: std.EnumArray(IndexKind, u32) = .initFill(0);
    var pops: populations.Index = .{};
    var scratch: []u8 = &.{};
    for (build_order) |kind| {
        if (!p.contains(kind)) continue;
        builds.getPtr(kind).* += 1;
        const mark = rec.begin();
        defer rec.end(mark, "index", @tagName(kind)) catch {};
        if (kind == .populations) {
            pops = try populations.build(gpa, cat, sources, decls);
            continue;
        }
        for (cat.entries, sources) |*entry, *src| {
            if (entry.status != .inspectable) continue;
            switch (kind) {
                .blocks => src.inspection = inspect.inspect(gpa, entry.bytes, entry.body_offset) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    // Unreachable for catalog entries (bounded at 1 MiB).
                    error.SourceTooLarge => null,
                },
                .content_mask => if (src.inspection) |*insp| {
                    src.mask = try inspect.contentMask(gpa, entry.bytes, insp);
                },
                .passages => if (src.inspection) |*insp| {
                    src.passages = try buildPassages(gpa, entry.bytes, insp);
                },
                .sentences => if (src.inspection) |*insp| {
                    src.sentences = try buildSentences(gpa, src.mask, insp);
                },
                .words => if (src.inspection) |*insp| {
                    src.line_starts = try buildLineStarts(gpa, entry.bytes);
                    const w = try buildWords(gpa, src.mask, insp);
                    src.words = w.words;
                    src.words_truncated = w.truncated;
                },
                .inlines => if (src.inspection) |*insp| {
                    if (scratch.len < entry.bytes.len) scratch = try gpa.alloc(u8, entry.bytes.len);
                    src.inlines = try inspect.inlineElements(gpa, entry.bytes, insp, scratch);
                    if (src.line_starts.len == 0) src.line_starts = try buildLineStarts(gpa, entry.bytes);
                },
                .populations => unreachable,
            }
        }
    }
    return .{ .plan = p, .sources = sources, .builds = builds, .populations = pops };
}

fn buildPassages(gpa: std.mem.Allocator, bytes: []const u8, insp: *const inspect.Inspection) ![]const Passage {
    var out: std.ArrayList(Passage) = .empty;
    for (insp.blocks, 0..) |blk, i| {
        const lines = blk.span.line_end - blk.span.line_start + 1;
        if (lines < 2) continue;
        var key: std.ArrayList(u8) = .empty;
        var it = std.mem.splitScalar(u8, bytes[blk.span.start..blk.span.end], '\n');
        var first = true;
        while (it.next()) |line| {
            if (!first) try key.append(gpa, '\n');
            first = false;
            try key.appendSlice(gpa, std.mem.trimEnd(u8, line, " \t\r"));
        }
        try out.append(gpa, .{ .block = @intCast(i), .line_count = lines, .key = try key.toOwnedSlice(gpa) });
    }
    return out.toOwnedSlice(gpa);
}

fn buildLineStarts(gpa: std.mem.Allocator, bytes: []const u8) ![]const u32 {
    var out: std.ArrayList(u32) = .empty;
    try out.append(gpa, 0);
    for (bytes, 0..) |c, i| {
        if (c == '\n') try out.append(gpa, @intCast(i + 1));
    }
    return out.toOwnedSlice(gpa);
}

/// Word characters: ASCII letters, digits, `_`, and non-ASCII scalars
/// outside the Latin-1 punctuation, general punctuation through
/// miscellaneous symbols, CJK punctuation, and fullwidth ASCII punctuation
/// ranges. Shared with whole-word literal matching.
pub fn isWordScalar(cp: u21) bool {
    if (cp < 0x80) return std.ascii.isAlphanumeric(@intCast(cp)) or cp == '_';
    return !((cp >= 0x80 and cp <= 0xBF) or (cp >= 0x2000 and cp <= 0x2BFF) or (cp >= 0x3000 and cp <= 0x303F) or (cp >= 0xFE30 and cp <= 0xFE4F) or (cp >= 0xFF00 and cp <= 0xFF0F));
}

/// The scalar at `i` and its byte length; an invalid sequence reads as one
/// byte (a non-word scalar).
pub fn scalarAt(s: []const u8, i: usize) struct { cp: u21, len: usize } {
    const len = std.unicode.utf8ByteSequenceLength(s[i]) catch return .{ .cp = 0x80, .len = 1 };
    if (i + len > s.len) return .{ .cp = 0x80, .len = 1 };
    const cp = std.unicode.utf8Decode(s[i .. i + len]) catch return .{ .cp = 0x80, .len = 1 };
    return .{ .cp = cp, .len = len };
}

fn apostropheLen(s: []const u8, i: usize) usize {
    if (s[i] == '\'') return 1;
    return if (std.mem.startsWith(u8, s[i..], "\u{2019}")) 3 else 0;
}

const WordList = struct { words: []const Word, truncated: bool };

fn buildWords(gpa: std.mem.Allocator, mask: []const u8, insp: *const inspect.Inspection) !WordList {
    var out: std.ArrayList(Word) = .empty;
    for (insp.blocks, 0..) |blk, bi| {
        var i: usize = blk.span.start;
        const e: usize = blk.span.end;
        var pending_break = true;
        while (i < e) {
            const sc = scalarAt(mask[0..e], i);
            if (!isWordScalar(sc.cp)) {
                if (terminatorLen(mask[0..e], i) > 0) pending_break = true;
                i += sc.len;
                continue;
            }
            const start = i;
            i += sc.len;
            while (i < e) {
                const next = scalarAt(mask[0..e], i);
                if (isWordScalar(next.cp)) {
                    i += next.len;
                    continue;
                }
                const ap = apostropheLen(mask[0..e], i);
                if (ap > 0 and i + ap < e and isWordScalar(scalarAt(mask[0..e], i + ap).cp)) {
                    i += ap;
                    continue;
                }
                break;
            }
            if (out.items.len == max_words_per_source) return .{ .words = try out.toOwnedSlice(gpa), .truncated = true };
            try out.append(gpa, .{ .start = @intCast(start), .end = @intCast(i), .block = @intCast(bi), .break_before = pending_break });
            pending_break = false;
        }
    }
    return .{ .words = try out.toOwnedSlice(gpa), .truncated = false };
}

fn isWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

/// Length of a sentence terminator at `i` (`.`, `!`, `?`, or U+2026), else 0.
fn terminatorLen(s: []const u8, i: usize) usize {
    return switch (s[i]) {
        '.', '!', '?' => 1,
        0xE2 => if (std.mem.startsWith(u8, s[i..], "\u{2026}")) 3 else 0,
        else => 0,
    };
}

/// Length of a closing mark that may follow a terminator: emphasis markers,
/// quotes, and brackets (ASCII and U+2019/U+201D).
fn closerLen(s: []const u8, i: usize) usize {
    return switch (s[i]) {
        '*', '_', '"', '\'', ')', ']' => 1,
        0xE2 => if (std.mem.startsWith(u8, s[i..], "\u{2019}") or std.mem.startsWith(u8, s[i..], "\u{201D}")) 3 else 0,
        else => 0,
    };
}

fn countWords(s: []const u8) u32 {
    var words: u32 = 0;
    var in_word = false;
    var has_alnum = false;
    for (s) |c| {
        if (c == ' ') {
            if (in_word and has_alnum) words += 1;
            in_word = false;
            has_alnum = false;
        } else {
            in_word = true;
            if (std.ascii.isAlphanumeric(c) or c >= 0x80) has_alnum = true;
        }
    }
    if (in_word and has_alnum) words += 1;
    return words;
}

/// Segment every block's masked text into sentences. A sentence ends at a
/// run of terminators, plus any closers, that is followed by whitespace or
/// the block end; trailing text without a terminator is a sentence too.
/// There is no abbreviation list: segmentation is purely punctuation-based.
fn buildSentences(gpa: std.mem.Allocator, mask: []const u8, insp: *const inspect.Inspection) ![]const Sentence {
    var out: std.ArrayList(Sentence) = .empty;
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(gpa);
    for (insp.blocks, 0..) |blk, bi| {
        const e: usize = blk.span.end;
        var i: usize = blk.span.start;
        var line = blk.span.line_start;
        var line_start_offset: usize = i;
        const first_in_block = out.items.len;
        while (i < e) {
            while (i < e and isWs(mask[i])) : (i += 1) {
                if (mask[i] == '\n') {
                    line += 1;
                    line_start_offset = i + 1;
                }
            }
            if (i >= e) break;
            const start = i;
            const start_line = line;
            const column: u32 = @intCast(start - line_start_offset + 1);
            var end: usize = e;
            while (i < e) {
                if (mask[i] == '\n') {
                    line += 1;
                    line_start_offset = i + 1;
                }
                const t = terminatorLen(mask, i);
                if (t == 0) {
                    i += 1;
                    continue;
                }
                var j = i + t;
                while (j < e) {
                    const more = terminatorLen(mask, j);
                    if (more == 0) break;
                    j += more;
                }
                while (j < e) {
                    const c = closerLen(mask, j);
                    if (c == 0) break;
                    j += c;
                }
                i = j;
                if (j >= e or isWs(mask[j])) {
                    end = j;
                    break;
                }
            }
            if (i >= e) {
                end = e;
                while (end > start and isWs(mask[end - 1])) end -= 1;
            }
            if (end - start > max_sentence_bytes) continue;
            key.clearRetainingCapacity();
            var prev_space = false;
            for (mask[start..end]) |c| {
                if (isWs(c)) {
                    if (!prev_space) try key.append(gpa, ' ');
                    prev_space = true;
                } else {
                    try key.append(gpa, c);
                    prev_space = false;
                }
            }
            const owned = try gpa.dupe(u8, key.items);
            try out.append(gpa, .{
                .block = @intCast(bi),
                .start = @intCast(start),
                .end = @intCast(end),
                .line_start = start_line,
                .line_end = line,
                .column = column,
                .words = countWords(owned),
                .block_final = false,
                .key = owned,
            });
        }
        if (out.items.len > first_in_block) out.items[out.items.len - 1].block_final = true;
    }
    return out.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn ruleFor(module: rulepack.ModuleId) rulepack.Rule {
    return .{ .id = "r", .params = switch (module) {
        .exact_duplicate_passages => .{ .exact_duplicate_passages = .{} },
        .repeated_sentences => .{ .repeated_sentences = .{} },
        .literal_inventory => .{ .literal_inventory = .{ .literals = &.{"x"} } },
        .punctuation_inventory => .{ .punctuation_inventory = .{ .characters = &.{";"} } },
        .companion_copies => .{ .companion_copies = .{ .populations = &.{} } },
        .section_fingerprints => .{ .section_fingerprints = .{} },
        .phrase_frequency => .{ .phrase_frequency = .{} },
        .placeholder_literals => .{ .placeholder_literals = .{} },
        .near_duplicate_passages => .{ .near_duplicate_passages = .{} },
        .link_inventory => .{ .link_inventory = .{} },
        .formatting_composition => .{ .formatting_composition = .{} },
    } };
}

test "planner builds only what selected modules need, closed under dependencies" {
    try std.testing.expectEqual(Plan.empty, plan(&.{}, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .passages }), plan(&.{ruleFor(.exact_duplicate_passages)}, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .content_mask }), plan(&.{ ruleFor(.literal_inventory), ruleFor(.punctuation_inventory) }, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .content_mask, .sentences }), plan(&.{ ruleFor(.repeated_sentences), ruleFor(.repeated_sentences) }, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .populations }), plan(&.{ruleFor(.companion_copies)}, false));
    try std.testing.expectEqual(Plan.initMany(&.{.blocks}), plan(&.{ruleFor(.section_fingerprints)}, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .content_mask, .populations }), plan(&.{ruleFor(.punctuation_inventory)}, true));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .content_mask, .words }), plan(&.{ruleFor(.phrase_frequency)}, false));
    try std.testing.expectEqual(Plan.initMany(&.{ .blocks, .content_mask }), plan(&.{ruleFor(.placeholder_literals)}, false));
}

test "words keep inner apostrophes, mark sentence breaks, and resolve lines without rescans" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = "Don\u{2019}t stop. The caf\u{e9}\u{2014}open `code` now\n\nNext 'quoted' x\n";
    const insp = try inspect.inspect(a, src, 0);
    const w = try buildWords(a, try inspect.contentMask(a, src, &insp), &insp);
    var texts: std.ArrayList(u8) = .empty;
    for (w.words) |word| try texts.print(a, "{s}{s}|", .{ if (word.break_before) "^" else "", src[word.start..word.end] });
    try std.testing.expectEqualStrings("^Don\u{2019}t|stop|^The|caf\u{e9}|open|now|^Next|quoted|x|", texts.items);
    const si: SourceIndex = .{ .line_starts = try buildLineStarts(a, src) };
    const lc = si.lineColumn(@intCast(std.mem.indexOf(u8, src, "Next").?));
    try std.testing.expectEqual(@as(u32, 3), lc.line);
    try std.testing.expectEqual(@as(u32, 1), lc.column);
    try std.testing.expectEqual(@as(u32, 6), si.lineColumn(5).column);
}

test "a punctuation-only run builds no unrelated index, and sharing rules reuse one build" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const entries = [_]catalog.Entry{.{ .path = "x/a.md", .collection = "x", .status = .inspectable, .bytes = "One; two. Three; four.\n" }};
    const cat: catalog.Catalog = .{ .entries = &entries, .skipped = &.{}, .discovered = 1, .discovery_truncated = false, .corpus_truncated = false };
    var rec: run_cost.Recorder = .{};

    const punctuation = [_]rulepack.Rule{ruleFor(.punctuation_inventory)};
    const alone = try build(a, &cat, plan(&punctuation, false), &.{}, &rec);
    for (std.meta.tags(IndexKind)) |kind| {
        const want: u32 = if (kind == .blocks or kind == .content_mask) 1 else 0;
        try std.testing.expectEqual(want, alone.builds.get(kind));
    }
    try std.testing.expectEqual(@as(usize, 0), alone.sources[0].sentences.len);
    try std.testing.expectEqual(@as(usize, 0), alone.sources[0].passages.len);

    // Three rules read the content mask; it is still built once.
    const shared = [_]rulepack.Rule{ ruleFor(.punctuation_inventory), ruleFor(.literal_inventory), ruleFor(.repeated_sentences) };
    const idx = try build(a, &cat, plan(&shared, false), &.{}, &rec);
    const u = try uses(a, &shared, &idx);
    try std.testing.expectEqual(@as(usize, 3), u.len);
    try std.testing.expectEqualStrings("content_mask", u[1].name);
    try std.testing.expectEqual(@as(u32, 1), u[1].builds);
    try std.testing.expectEqual(@as(u32, 3), u[1].consumers);
    try std.testing.expectEqualStrings("sentences", u[2].name);
    try std.testing.expectEqual(@as(u32, 1), u[2].consumers);
}

fn sentencesOf(a: std.mem.Allocator, src: []const u8) ![]const Sentence {
    const insp = try inspect.inspect(a, src, 0);
    return buildSentences(a, try inspect.contentMask(a, src, &insp), &insp);
}

test "sentences carry exact spans, lines, columns, words, and block-final flags" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = "Root cause reassigned. Verification status: External. **The system kept the ritual.**\n\nNo terminator here\nacross lines\n";
    const s = try sentencesOf(a, src);
    try std.testing.expectEqual(@as(usize, 4), s.len);
    try std.testing.expectEqualStrings("Root cause reassigned.", src[s[0].start..s[0].end]);
    try std.testing.expectEqualStrings("**The system kept the ritual.**", src[s[2].start..s[2].end]);
    try std.testing.expectEqual(@as(u32, 55), s[2].column);
    try std.testing.expect(!s[1].block_final and s[2].block_final);
    try std.testing.expectEqual(@as(u32, 5), s[2].words);
    try std.testing.expectEqualStrings("No terminator here across lines", s[3].key);
    try std.testing.expectEqual(@as(u32, 3), s[3].line_start);
    try std.testing.expectEqual(@as(u32, 4), s[3].line_end);
    try std.testing.expect(s[3].block_final);
}

test "sentence segmentation handles ellipses, closers, inner dots, and masked markup" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = "Version 3.14 shipped\u{2026} \u{201C}Was it?\u{201D} Yes `x. y` done. See [it](a.b).\n";
    const s = try sentencesOf(a, src);
    try std.testing.expectEqual(@as(usize, 4), s.len);
    try std.testing.expectEqualStrings("Version 3.14 shipped\u{2026}", s[0].key);
    try std.testing.expectEqualStrings("\u{201C}Was it?\u{201D}", s[1].key);
    try std.testing.expectEqualStrings("Yes done.", s[2].key);
    try std.testing.expectEqualStrings("See it .", s[3].key);
}

test "passages normalize line endings and trailing spaces only" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = "One line\n\nVerse one  \r\n  verse two\t\r\n\n- single item\n";
    const insp = try inspect.inspect(a, src, 0);
    const p = try buildPassages(a, src, &insp);
    try std.testing.expectEqual(@as(usize, 1), p.len);
    try std.testing.expectEqualStrings("Verse one\n  verse two", p[0].key);
    try std.testing.expectEqual(@as(u32, 2), p[0].line_count);
}
