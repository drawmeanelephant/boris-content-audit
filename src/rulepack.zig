//! Closed, versioned JSON rule packs for the generic source audit.
//!
//! A rule pack selects native modules and supplies their parameters. It is
//! data only: no expressions, no scripting, no query language. Every object
//! is closed (unknown keys are rejected), every value is range-checked, and a
//! rejected pack carries one exact diagnostic naming the JSON path, a stable
//! code, and a detail. The full contract is docs/rule-pack-v1.md.
//!
//! Canonicalization resolves every default and re-serializes the pack with
//! sorted keys and no insignificant whitespace. The pack digest is the
//! SHA-256 of those canonical bytes. Each rule also carries an instance
//! digest over only its behavior (module, module version, scope, params), so
//! renaming a rule or changing its severity/blocking metadata never changes
//! the identity of what it measures.

const std = @import("std");
const util = @import("util.zig");
const inspect = @import("inspect.zig");

pub const format_id = "boris-content-audit-rule-pack";
/// Schema versions this build reads. Version 2 is version 1 plus scoped
/// exclusions and reviewed exceptions (docs/rule-pack-v2.md); version 3 is
/// version 2 plus continuity declarations (docs/rule-pack-v3.md). A pack
/// canonicalizes to the same bytes it always did for its own version.
pub const min_schema_version: u32 = 1;
pub const max_schema_version: u32 = 3;
pub const max_pack_bytes: usize = util.max_policy_bytes;
pub const max_rules: usize = 128;
pub const max_id_bytes: usize = 64;
pub const max_description_bytes: usize = 1024;
pub const max_collections: usize = 256;
pub const max_collection_bytes: usize = 255;
pub const max_literals: usize = 256;
pub const max_literal_bytes: usize = 128;
pub const max_characters: usize = 64;
pub const max_exclusions: usize = 1024;
pub const max_exclusion_bytes: usize = 1024;
pub const max_exceptions: usize = 10_000;
pub const max_reason_bytes: usize = 1024;
pub const max_populations: usize = 64;
pub const max_host_sections: usize = 64;
pub const max_relation_kinds: usize = 32;
pub const max_mappings: usize = 100_000;
pub const max_record_id_bytes: usize = 255;
pub const max_continuity: usize = max_rules;
pub const max_phrase_words: u32 = 8;
/// Passages with more words are not compared for near duplication.
pub const max_passage_words: u32 = 2_000;

/// Native module registry. A module's version changes whenever the findings
/// it emits for unchanged input and parameters could change.
pub const ModuleId = enum {
    exact_duplicate_passages,
    repeated_sentences,
    literal_inventory,
    punctuation_inventory,
    companion_copies,
    section_fingerprints,
    phrase_frequency,
    placeholder_literals,
    near_duplicate_passages,
    link_inventory,
    formatting_composition,

    pub fn name(self: ModuleId) []const u8 {
        return switch (self) {
            .exact_duplicate_passages => "text.exact-duplicate-passages",
            .repeated_sentences => "text.repeated-sentences",
            .literal_inventory => "text.literal-inventory",
            .punctuation_inventory => "text.punctuation-inventory",
            .companion_copies => "population.companion-copies",
            .section_fingerprints => "structure.section-fingerprints",
            .phrase_frequency => "text.phrase-frequency",
            .placeholder_literals => "text.placeholder-literals",
            .near_duplicate_passages => "text.near-duplicate-passages",
            .link_inventory => "text.link-inventory",
            .formatting_composition => "structure.formatting-composition",
        };
    }

    pub fn version(self: ModuleId) u32 {
        return switch (self) {
            .exact_duplicate_passages, .repeated_sentences, .literal_inventory, .punctuation_inventory, .companion_copies, .section_fingerprints, .phrase_frequency, .placeholder_literals, .near_duplicate_passages, .link_inventory, .formatting_composition => 1,
        };
    }

    pub fn parse(s: []const u8) ?ModuleId {
        for (std.meta.tags(ModuleId)) |id| {
            if (util.eql(s, id.name())) return id;
        }
        return null;
    }
};

pub const Severity = enum {
    info,
    warning,

    pub fn parse(s: []const u8) ?Severity {
        if (util.eql(s, "info")) return .info;
        if (util.eql(s, "warning")) return .warning;
        return null;
    }
};

pub const Position = enum {
    any,
    block_final,

    pub fn parse(s: []const u8) ?Position {
        if (util.eql(s, "any")) return .any;
        if (util.eql(s, "block_final")) return .block_final;
        return null;
    }
};

pub const Scope = struct {
    /// Sorted, unique collection names. Empty selects every collection.
    collections: []const []const u8 = &.{},
    blocks: inspect.BlockSet = inspect.default_blocks,
    /// Schema 2: content-root-relative paths and record ids the rule never
    /// inspects. Sorted, unique.
    exclude_paths: []const []const u8 = &.{},
    exclude_records: []const []const u8 = &.{},

    pub fn includesCollection(self: *const Scope, collection: []const u8) bool {
        if (self.collections.len == 0) return true;
        for (self.collections) |c| {
            if (util.eql(c, collection)) return true;
        }
        return false;
    }
};

pub const ExactDuplicatePassages = struct {
    min_lines: u32 = 2,
    min_records: u32 = 2,
};

pub const RepeatedSentences = struct {
    min_words: u32 = 4,
    min_records: u32 = 2,
    min_occurrences: u32 = 2,
    position: Position = .any,
    ignore_emphasis: bool = true,
    case_sensitive: bool = true,
};

pub const LiteralInventory = struct {
    /// Sorted by unsigned byte order, unique under the selected case rule.
    literals: []const []const u8,
    case_sensitive: bool = false,
    whole_word: bool = true,
    min_occurrences: u32 = 1,
};

pub const PunctuationInventory = struct {
    /// Single Unicode scalar values, sorted by code point, unique.
    characters: []const []const u8,
};

pub const Report = enum {
    /// Populations whose association is not resolved or whose copies differ.
    divergent,
    /// Every population, including exact copies.
    all,

    pub fn parse(s: []const u8) ?Report {
        if (util.eql(s, "divergent")) return .divergent;
        if (util.eql(s, "all")) return .all;
        return null;
    }
};

pub const CompanionCopies = struct {
    /// Indexes into `Pack.populations`, ascending (so in declaration id order).
    populations: []const usize,
    report: Report = .divergent,
};

pub const SectionFingerprints = struct {
    min_level: u8 = 2,
    max_level: u8 = 2,
    min_records: u32 = 2,
    /// Include heading titles; false fingerprints heading levels only.
    titles: bool = true,
};

pub const PhraseFrequency = struct {
    /// Words per phrase.
    n: u32 = 3,
    min_occurrences: u32 = 3,
    min_records: u32 = 2,
    case_sensitive: bool = false,
};

/// Built-in placeholder shapes. See docs/generic-audit.md.
pub const PlaceholderClass = enum {
    todo_markers,
    lorem_ipsum,
    template_tokens,
    bracket_placeholders,

    pub fn parse(s: []const u8) ?PlaceholderClass {
        return std.meta.stringToEnum(PlaceholderClass, s);
    }
};

pub const PlaceholderClasses = std.EnumSet(PlaceholderClass);

pub const PlaceholderLiterals = struct {
    classes: PlaceholderClasses = .full,
    /// Extra case-sensitive literals, sorted by byte order, unique.
    literals: []const []const u8 = &.{},
    min_records: u32 = 1,
};

pub const NearDuplicatePassages = struct {
    /// Passages (in-scope blocks) with fewer words are not compared.
    min_words: u32 = 12,
    /// Words per shingle.
    shingle_words: u32 = 4,
    /// Minimum shingle-set Jaccard similarity, in percent.
    min_similarity: u32 = 70,
    case_sensitive: bool = false,
};

/// Link kinds the link inventory can select, in canonical order.
pub const LinkKind = enum {
    link,
    image,
    autolink,
    wiki_link,
    reference_link,
    reference_definition,

    pub fn parse(s: []const u8) ?LinkKind {
        return std.meta.stringToEnum(LinkKind, s);
    }
};

pub const LinkKinds = std.EnumSet(LinkKind);

pub const LinkInventory = struct {
    kinds: LinkKinds = .full,
    min_occurrences: u32 = 1,
};

/// Formatting features, in canonical (and output) order.
pub const Feature = enum {
    @"block.paragraph",
    @"block.heading",
    @"block.blockquote",
    @"block.list_item",
    @"block.table",
    @"block.code",
    @"block.html",
    @"block.comment",
    @"inline.emphasis",
    @"inline.strong",
    @"inline.strikethrough",
    @"inline.code_span",
    @"inline.link",
    @"inline.image",
    @"inline.autolink",
    @"inline.wiki_link",
    @"inline.reference_link",
    @"inline.html",
    @"inline.hard_break",

    pub fn parse(s: []const u8) ?Feature {
        return std.meta.stringToEnum(Feature, s);
    }
};

pub const Features = std.EnumSet(Feature);

pub const FormattingComposition = struct {
    features: Features = .full,
};

pub const Params = union(ModuleId) {
    exact_duplicate_passages: ExactDuplicatePassages,
    repeated_sentences: RepeatedSentences,
    literal_inventory: LiteralInventory,
    punctuation_inventory: PunctuationInventory,
    companion_copies: CompanionCopies,
    section_fingerprints: SectionFingerprints,
    phrase_frequency: PhraseFrequency,
    placeholder_literals: PlaceholderLiterals,
    near_duplicate_passages: NearDuplicatePassages,
    link_inventory: LinkInventory,
    formatting_composition: FormattingComposition,
};

/// One configured standalone-to-host mapping: explicit companion evidence.
pub const Mapping = struct { standalone: []const u8, host: []const u8 };

/// A population declaration (schema 2): which records are standalone
/// companions, which records host their embedded copies, and which explicit
/// evidence associates the two. The engine never groups records on any
/// other basis. See docs/populations.md.
pub const PopulationDecl = struct {
    id: []const u8,
    description: ?[]const u8 = null,
    /// Sorted, unique, disjoint from `host_collections`.
    standalone_collections: []const []const u8,
    host_collections: []const []const u8,
    /// Sorted, unique heading titles that open embedded-copy regions in a
    /// host. Empty means the whole host body.
    host_sections: []const []const u8 = &.{},
    blocks: inspect.BlockSet = inspect.default_blocks,
    parent: bool = false,
    /// Sorted, unique frontmatter relation kinds that count as evidence.
    relation_kinds: []const []const u8 = &.{},
    /// Sorted by `standalone`, unique.
    mappings: []const Mapping = &.{},

    pub fn isStandaloneCollection(self: *const PopulationDecl, c: []const u8) bool {
        return containsSorted(self.standalone_collections, c);
    }

    pub fn isHostCollection(self: *const PopulationDecl, c: []const u8) bool {
        return containsSorted(self.host_collections, c);
    }

    pub fn countsRelation(self: *const PopulationDecl, kind: []const u8) bool {
        return containsSorted(self.relation_kinds, kind);
    }

    pub fn mappedHost(self: *const PopulationDecl, standalone: []const u8) ?[]const u8 {
        const i = std.sort.binarySearch(Mapping, self.mappings, standalone, struct {
            fn order(key: []const u8, m: Mapping) std.math.Order {
                return std.mem.order(u8, key, m.standalone);
            }
        }.order) orelse return null;
        return self.mappings[i].host;
    }
};

pub fn containsSorted(list: []const []const u8, s: []const u8) bool {
    return std.sort.binarySearch([]const u8, list, s, struct {
        fn order(key: []const u8, item: []const u8) std.math.Order {
            return std.mem.order(u8, key, item);
        }
    }.order) != null;
}

pub const Rule = struct {
    id: []const u8,
    description: ?[]const u8 = null,
    severity: Severity = .info,
    /// Repository-declared blocking intent. Data for consumers; the engine
    /// never changes its exit status because of it.
    blocking: bool = false,
    scope: Scope = .{},
    params: Params,
    /// `sha256:<hex>` over the canonical behavior object.
    instance_digest: []const u8 = "",

    pub fn module(self: *const Rule) ModuleId {
        return std.meta.activeTag(self.params);
    }
};

/// A reviewed exception: a reviewer's note attached to one finding. It never
/// removes the finding or changes its measurements.
pub const Exception = struct {
    id: []const u8,
    /// Index into `Pack.rules` of the rule the exception names.
    rule: usize,
    /// `sha256:<hex>` finding id the exception applies to.
    finding_id: []const u8,
    reason: []const u8,
};

/// A continuity declaration (schema 3): the pack author states that a rule
/// deliberately replaces an earlier rule instance, so a baseline comparison
/// matches the two by subject. The engine never infers this.
pub const Continuity = struct {
    id: []const u8,
    /// Index into `Pack.rules` of the successor rule.
    rule: usize,
    /// `sha256:<hex>` instance digest of the predecessor rule.
    from_instance_digest: []const u8,
    reason: []const u8,
};

pub const Pack = struct {
    schema_version: u32 = 1,
    pack_id: []const u8,
    pack_version: []const u8,
    description: ?[]const u8 = null,
    rules: []const Rule,
    /// Sorted by id.
    exceptions: []const Exception = &.{},
    /// Sorted by id.
    populations: []const PopulationDecl = &.{},
    /// Sorted by id.
    continuity: []const Continuity = &.{},
    /// Canonical serialization and its `sha256:<hex>` digest.
    canonical: []const u8,
    digest: []const u8,
};

pub const Code = enum {
    invalid_json,
    duplicate_key,
    unknown_key,
    missing_key,
    wrong_type,
    invalid_value,
    out_of_range,
    unsupported_format,
    unsupported_schema_version,
    unknown_module,
    unsupported_module_version,
    duplicate_entry,
    duplicate_rule_id,
    duplicate_rule_instance,
    too_many,
    unknown_rule,
    unknown_population,
};

/// One exact rejection: `$.rules[2].params.min_words: out_of_range: ...`.
pub const Diagnostic = struct {
    path: []const u8 = "$",
    code: Code = .invalid_json,
    detail: []const u8 = "",

    pub fn render(self: *const Diagnostic, gpa: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(gpa, "{s}: {s}: {s}", .{ self.path, @tagName(self.code), self.detail });
    }
};

pub const Error = error{ InvalidRulePack, OutOfMemory };

const Ctx = struct {
    gpa: std.mem.Allocator,
    diag: *Diagnostic,
    schema_version: u32 = 1,
    /// Parsed before rules, so module params can name declarations.
    populations: []const PopulationDecl = &.{},

    fn fail(self: *Ctx, path: []const u8, code: Code, comptime fmt: []const u8, args: anytype) Error {
        self.diag.* = .{ .path = path, .code = code, .detail = try std.fmt.allocPrint(self.gpa, fmt, args) };
        return error.InvalidRulePack;
    }

    fn child(self: *Ctx, path: []const u8, key: []const u8) Error![]const u8 {
        return std.fmt.allocPrint(self.gpa, "{s}.{s}", .{ path, key });
    }

    fn index(self: *Ctx, path: []const u8, i: usize) Error![]const u8 {
        return std.fmt.allocPrint(self.gpa, "{s}[{d}]", .{ path, i });
    }
};

fn typeName(v: std.json.Value) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => "boolean",
        .integer, .float, .number_string => "number",
        .string => "string",
        .array => "array",
        .object => "object",
    };
}

const Obj = struct {
    ctx: *Ctx,
    map: std.json.ObjectMap,
    path: []const u8,

    fn of(ctx: *Ctx, v: std.json.Value, path: []const u8) Error!Obj {
        if (v != .object) return ctx.fail(path, .wrong_type, "expected object, found {s}", .{typeName(v)});
        return .{ .ctx = ctx, .map = v.object, .path = path };
    }

    /// Reject the first key (in document order) outside `allowed`.
    fn closed(self: Obj, allowed: []const []const u8) Error!void {
        for (self.map.keys()) |key| {
            for (allowed) |name| {
                if (util.eql(key, name)) break;
            } else return self.ctx.fail(try self.ctx.child(self.path, key), .unknown_key, "key is not part of the closed schema", .{});
        }
    }

    fn get(self: Obj, key: []const u8) ?std.json.Value {
        return self.map.get(key);
    }

    fn require(self: Obj, key: []const u8) Error!std.json.Value {
        return self.map.get(key) orelse self.ctx.fail(try self.ctx.child(self.path, key), .missing_key, "required key is absent", .{});
    }

    fn string(self: Obj, key: []const u8, v: std.json.Value) Error![]const u8 {
        if (v != .string) return self.ctx.fail(try self.ctx.child(self.path, key), .wrong_type, "expected string, found {s}", .{typeName(v)});
        return v.string;
    }

    fn optBool(self: Obj, key: []const u8, default: bool) Error!bool {
        const v = self.get(key) orelse return default;
        if (v != .bool) return self.ctx.fail(try self.ctx.child(self.path, key), .wrong_type, "expected boolean, found {s}", .{typeName(v)});
        return v.bool;
    }

    fn intIn(self: Obj, key: []const u8, v: std.json.Value, min: u32, max: u32) Error!u32 {
        const p = try self.ctx.child(self.path, key);
        switch (v) {
            .integer => |n| {
                if (n < min or n > max) return self.ctx.fail(p, .out_of_range, "expected integer in {d}..{d}, found {d}", .{ min, max, n });
                return @intCast(n);
            },
            .number_string => return self.ctx.fail(p, .out_of_range, "expected integer in {d}..{d}", .{ min, max }),
            else => return self.ctx.fail(p, .wrong_type, "expected integer, found {s}", .{if (v == .float) "non-integer number" else typeName(v)}),
        }
    }

    fn optIntIn(self: Obj, key: []const u8, default: u32, min: u32, max: u32) Error!u32 {
        const v = self.get(key) orelse return default;
        return self.intIn(key, v, min, max);
    }

    fn optEnum(self: Obj, comptime E: type, key: []const u8, default: E, comptime expected: []const u8) Error!E {
        const v = self.get(key) orelse return default;
        const s = try self.string(key, v);
        return E.parse(s) orelse self.ctx.fail(try self.ctx.child(self.path, key), .invalid_value, "expected one of " ++ expected, .{});
    }

    fn array(self: Obj, key: []const u8, v: std.json.Value, min: usize, max: usize) Error![]const std.json.Value {
        const p = try self.ctx.child(self.path, key);
        if (v != .array) return self.ctx.fail(p, .wrong_type, "expected array, found {s}", .{typeName(v)});
        const items = v.array.items;
        if (items.len < min) return self.ctx.fail(p, .out_of_range, "expected at least {d} entries", .{min});
        if (items.len > max) return self.ctx.fail(p, .too_many, "expected at most {d} entries, found {d}", .{ max, items.len });
        return items;
    }
};

fn isIdByte(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '.' or c == '_' or c == '-';
}

fn validId(s: []const u8) bool {
    if (s.len == 0 or s.len > max_id_bytes) return false;
    if (!((s[0] >= 'a' and s[0] <= 'z') or (s[0] >= '0' and s[0] <= '9'))) return false;
    for (s) |c| if (!isIdByte(c)) return false;
    return true;
}

fn validVersion(s: []const u8) bool {
    if (s.len == 0 or s.len > max_id_bytes) return false;
    for (s) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-' or c == '+')) return false;
    }
    return true;
}

fn hasControl(s: []const u8) bool {
    for (s) |c| if (c < 0x20 or c == 0x7f) return true;
    return false;
}

fn idField(o: Obj, key: []const u8) Error![]const u8 {
    const s = try o.string(key, try o.require(key));
    if (!validId(s)) return o.ctx.fail(try o.ctx.child(o.path, key), .invalid_value, "expected 1..{d} bytes of [a-z0-9._-] starting with [a-z0-9]", .{max_id_bytes});
    return s;
}

fn descriptionField(o: Obj) Error!?[]const u8 {
    const v = o.get("description") orelse return null;
    const s = try o.string("description", v);
    if (s.len > max_description_bytes or hasControl(s)) return o.ctx.fail(try o.ctx.child(o.path, "description"), .invalid_value, "expected at most {d} bytes without control characters", .{max_description_bytes});
    return s;
}

fn lessBytes(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Sort a string list and reject the first duplicate under `eq`.
fn sortUnique(o: Obj, key: []const u8, list: [][]const u8, comptime eq: fn ([]const u8, []const u8) bool) Error!void {
    std.mem.sort([]const u8, list, {}, lessBytes);
    var i: usize = 1;
    while (i < list.len) : (i += 1) {
        if (eq(list[i - 1], list[i])) return o.ctx.fail(try o.ctx.child(o.path, key), .duplicate_entry, "entry \"{s}\" appears more than once", .{list[i]});
    }
}

fn parseScope(ctx: *Ctx, v: ?std.json.Value, path: []const u8) Error!Scope {
    var scope: Scope = .{};
    const value = v orelse return scope;
    const o = try Obj.of(ctx, value, path);
    if (ctx.schema_version >= 2) {
        try o.closed(&.{ "collections", "blocks", "exclude_paths", "exclude_records" });
        scope.exclude_paths = try exclusionList(o, "exclude_paths", validExcludedPath, "a content-root-relative path of 1..{d} bytes without control characters, a leading '/', or a '.'/'..' segment");
        scope.exclude_records = try exclusionList(o, "exclude_records", validExcludedRecord, "a record id of 1..{d} bytes without control characters");
    } else try o.closed(&.{ "collections", "blocks" });
    if (o.get("collections")) |cv| {
        const items = try o.array("collections", cv, 0, max_collections);
        const list = try ctx.gpa.alloc([]const u8, items.len);
        const cpath = try ctx.child(path, "collections");
        for (items, 0..) |item, i| {
            const ipath = try ctx.index(cpath, i);
            if (item != .string) return ctx.fail(ipath, .wrong_type, "expected string, found {s}", .{typeName(item)});
            const s = item.string;
            if (s.len == 0 or s.len > max_collection_bytes or hasControl(s) or std.mem.indexOfScalar(u8, s, '/') != null)
                return ctx.fail(ipath, .invalid_value, "expected a top-level collection name of 1..{d} bytes without '/' or control characters", .{max_collection_bytes});
            list[i] = s;
        }
        try sortUnique(o, "collections", list, util.eql);
        scope.collections = list;
    }
    if (o.get("blocks")) |bv| scope.blocks = try parseBlocks(o, bv);
    return scope;
}

fn parseBlocks(o: Obj, bv: std.json.Value) Error!inspect.BlockSet {
    const ctx = o.ctx;
    const items = try o.array("blocks", bv, 1, std.meta.tags(inspect.BlockKind).len);
    const bpath = try ctx.child(o.path, "blocks");
    var blocks: inspect.BlockSet = .empty;
    for (items, 0..) |item, i| {
        const ipath = try ctx.index(bpath, i);
        if (item != .string) return ctx.fail(ipath, .wrong_type, "expected string, found {s}", .{typeName(item)});
        const kind = inspect.BlockKind.parse(item.string) orelse
            return ctx.fail(ipath, .invalid_value, "expected one of heading, paragraph, blockquote, list_item, table, html, code, comment", .{});
        if (blocks.contains(kind)) return ctx.fail(bpath, .duplicate_entry, "entry \"{s}\" appears more than once", .{item.string});
        blocks.insert(kind);
    }
    return blocks;
}

fn validExcludedPath(s: []const u8) bool {
    if (s.len == 0 or s.len > max_exclusion_bytes or hasControl(s) or s[0] == '/') return false;
    var it = std.mem.splitScalar(u8, s, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or util.eql(seg, ".") or util.eql(seg, "..")) return false;
    }
    return true;
}

fn validExcludedRecord(s: []const u8) bool {
    return s.len > 0 and s.len <= max_exclusion_bytes and !hasControl(s);
}

/// An optional sorted, unique list of exclusion strings.
fn exclusionList(o: Obj, key: []const u8, comptime valid: fn ([]const u8) bool, comptime expected: []const u8) Error![]const []const u8 {
    if (o.get(key) == null) return &.{};
    const list = try stringList(o, key, 0, max_exclusions);
    const lpath = try o.ctx.child(o.path, key);
    for (list, 0..) |s, i| {
        if (!valid(s)) return o.ctx.fail(try o.ctx.index(lpath, i), .invalid_value, "expected " ++ expected, .{max_exclusion_bytes});
    }
    try sortUnique(o, key, list, util.eql);
    return list;
}

fn asciiCaseEql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

fn lessAsciiFolded(_: void, a: []const u8, b: []const u8) bool {
    return switch (std.ascii.orderIgnoreCase(a, b)) {
        .lt => true,
        .gt => false,
        .eq => std.mem.order(u8, a, b) == .lt,
    };
}

fn isSingleNonWordScalar(s: []const u8) bool {
    if (s.len == 0) return false;
    const len = std.unicode.utf8ByteSequenceLength(s[0]) catch return false;
    if (len != s.len) return false;
    const cp = std.unicode.utf8Decode(s) catch return false;
    if (cp < 0x80) return std.ascii.isPrint(@intCast(cp)) and !std.ascii.isAlphanumeric(@intCast(cp)) and cp != ' ';
    return true;
}

fn stringList(o: Obj, key: []const u8, min: usize, max: usize) Error![][]const u8 {
    const items = try o.array(key, try o.require(key), min, max);
    const list = try o.ctx.gpa.alloc([]const u8, items.len);
    const lpath = try o.ctx.child(o.path, key);
    for (items, 0..) |item, i| {
        if (item != .string) return o.ctx.fail(try o.ctx.index(lpath, i), .wrong_type, "expected string, found {s}", .{typeName(item)});
        list[i] = item.string;
    }
    return list;
}

fn parseParams(ctx: *Ctx, module: ModuleId, v: ?std.json.Value, path: []const u8) Error!Params {
    const empty: std.json.Value = .{ .object = .empty };
    const o = try Obj.of(ctx, v orelse empty, path);
    switch (module) {
        .exact_duplicate_passages => {
            try o.closed(&.{ "min_lines", "min_records" });
            return .{ .exact_duplicate_passages = .{
                .min_lines = try o.optIntIn("min_lines", 2, 2, 1000),
                .min_records = try o.optIntIn("min_records", 2, 2, 100_000),
            } };
        },
        .repeated_sentences => {
            try o.closed(&.{ "min_words", "min_records", "min_occurrences", "position", "ignore_emphasis", "case_sensitive" });
            return .{ .repeated_sentences = .{
                .min_words = try o.optIntIn("min_words", 4, 1, 64),
                .min_records = try o.optIntIn("min_records", 2, 1, 100_000),
                .min_occurrences = try o.optIntIn("min_occurrences", 2, 2, 1_000_000),
                .position = try o.optEnum(Position, "position", .any, "any, block_final"),
                .ignore_emphasis = try o.optBool("ignore_emphasis", true),
                .case_sensitive = try o.optBool("case_sensitive", true),
            } };
        },
        .literal_inventory => {
            try o.closed(&.{ "literals", "case_sensitive", "whole_word", "min_occurrences" });
            const case_sensitive = try o.optBool("case_sensitive", false);
            const list = try stringList(o, "literals", 1, max_literals);
            const lpath = try ctx.child(path, "literals");
            for (list, 0..) |s, i| {
                if (s.len == 0 or s.len > max_literal_bytes or hasControl(s) or s[0] == ' ' or s[s.len - 1] == ' ')
                    return ctx.fail(try ctx.index(lpath, i), .invalid_value, "expected 1..{d} bytes without control characters or edge spaces", .{max_literal_bytes});
            }
            if (case_sensitive) {
                try sortUnique(o, "literals", list, util.eql);
            } else {
                std.mem.sort([]const u8, list, {}, lessAsciiFolded);
                var i: usize = 1;
                while (i < list.len) : (i += 1) {
                    if (asciiCaseEql(list[i - 1], list[i])) return ctx.fail(lpath, .duplicate_entry, "entry \"{s}\" duplicates \"{s}\" under case-insensitive matching", .{ list[i], list[i - 1] });
                }
            }
            return .{ .literal_inventory = .{
                .literals = list,
                .case_sensitive = case_sensitive,
                .whole_word = try o.optBool("whole_word", true),
                .min_occurrences = try o.optIntIn("min_occurrences", 1, 1, 1_000_000),
            } };
        },
        .punctuation_inventory => {
            try o.closed(&.{"characters"});
            const list = try stringList(o, "characters", 1, max_characters);
            const cpath = try ctx.child(path, "characters");
            for (list, 0..) |s, i| {
                if (!isSingleNonWordScalar(s))
                    return ctx.fail(try ctx.index(cpath, i), .invalid_value, "expected exactly one Unicode scalar that is not an ASCII letter, digit, space, or control", .{});
            }
            // UTF-8 byte order equals code point order.
            try sortUnique(o, "characters", list, util.eql);
            return .{ .punctuation_inventory = .{ .characters = list } };
        },
        .companion_copies => {
            try o.closed(&.{ "populations", "report" });
            const list = try stringList(o, "populations", 1, max_populations);
            const ppath = try ctx.child(path, "populations");
            const indexes = try ctx.gpa.alloc(usize, list.len);
            for (list, indexes, 0..) |s, *ix, i| {
                ix.* = for (ctx.populations, 0..) |decl, di| {
                    if (util.eql(decl.id, s)) break di;
                } else return ctx.fail(try ctx.index(ppath, i), .unknown_population, "no population declaration has id \"{s}\"", .{s});
            }
            try sortUnique(o, "populations", list, util.eql);
            std.mem.sort(usize, indexes, {}, std.sort.asc(usize));
            return .{ .companion_copies = .{
                .populations = indexes,
                .report = try o.optEnum(Report, "report", .divergent, "divergent, all"),
            } };
        },
        .section_fingerprints => {
            try o.closed(&.{ "min_level", "max_level", "min_records", "titles" });
            const min_level: u8 = @intCast(try o.optIntIn("min_level", 2, 1, 6));
            const max_level: u8 = @intCast(try o.optIntIn("max_level", 2, 1, 6));
            if (max_level < min_level) return ctx.fail(try ctx.child(path, "max_level"), .out_of_range, "expected integer in {d}..6 (at least min_level), found {d}", .{ min_level, max_level });
            return .{ .section_fingerprints = .{
                .min_level = min_level,
                .max_level = max_level,
                .min_records = try o.optIntIn("min_records", 2, 2, 100_000),
                .titles = try o.optBool("titles", true),
            } };
        },
        .phrase_frequency => {
            try o.closed(&.{ "n", "min_occurrences", "min_records", "case_sensitive" });
            return .{ .phrase_frequency = .{
                .n = try o.optIntIn("n", 3, 2, max_phrase_words),
                .min_occurrences = try o.optIntIn("min_occurrences", 3, 2, 1_000_000),
                .min_records = try o.optIntIn("min_records", 2, 1, 100_000),
                .case_sensitive = try o.optBool("case_sensitive", false),
            } };
        },
        .near_duplicate_passages => {
            try o.closed(&.{ "min_words", "shingle_words", "min_similarity", "case_sensitive" });
            const shingle_words = try o.optIntIn("shingle_words", 4, 2, max_phrase_words);
            const min_words = try o.optIntIn("min_words", 12, 4, max_passage_words);
            if (min_words < shingle_words) return ctx.fail(try ctx.child(path, "min_words"), .out_of_range, "expected integer in {d}..{d} (at least shingle_words), found {d}", .{ shingle_words, max_passage_words, min_words });
            return .{ .near_duplicate_passages = .{
                .min_words = min_words,
                .shingle_words = shingle_words,
                .min_similarity = try o.optIntIn("min_similarity", 70, 1, 100),
                .case_sensitive = try o.optBool("case_sensitive", false),
            } };
        },
        .link_inventory => {
            try o.closed(&.{ "kinds", "min_occurrences" });
            return .{ .link_inventory = .{
                .kinds = try enumSetField(LinkKind, o, "kinds", "link, image, autolink, wiki_link, reference_link, reference_definition"),
                .min_occurrences = try o.optIntIn("min_occurrences", 1, 1, 1_000_000),
            } };
        },
        .formatting_composition => {
            try o.closed(&.{"features"});
            return .{ .formatting_composition = .{ .features = try enumSetField(Feature, o, "features", "a feature name listed in docs/rule-pack-v1.md") } };
        },
        .placeholder_literals => {
            try o.closed(&.{ "classes", "literals", "min_records" });
            var classes: PlaceholderClasses = .full;
            if (o.get("classes")) |cv| {
                classes = .empty;
                const items = try o.array("classes", cv, 0, std.meta.tags(PlaceholderClass).len);
                const cpath = try ctx.child(path, "classes");
                for (items, 0..) |item, i| {
                    const ipath = try ctx.index(cpath, i);
                    if (item != .string) return ctx.fail(ipath, .wrong_type, "expected string, found {s}", .{typeName(item)});
                    const c = PlaceholderClass.parse(item.string) orelse return ctx.fail(ipath, .invalid_value, "expected one of todo_markers, lorem_ipsum, template_tokens, bracket_placeholders", .{});
                    if (classes.contains(c)) return ctx.fail(cpath, .duplicate_entry, "entry \"{s}\" appears more than once", .{item.string});
                    classes.insert(c);
                }
            }
            var literals: [][]const u8 = &.{};
            if (o.get("literals") != null) {
                literals = try stringList(o, "literals", 0, max_literals);
                const lpath = try ctx.child(path, "literals");
                for (literals, 0..) |lit, i| {
                    if (lit.len == 0 or lit.len > max_literal_bytes or hasControl(lit) or lit[0] == ' ' or lit[lit.len - 1] == ' ')
                        return ctx.fail(try ctx.index(lpath, i), .invalid_value, "expected 1..{d} bytes without control characters or edge spaces", .{max_literal_bytes});
                }
                try sortUnique(o, "literals", literals, util.eql);
            }
            if (classes.count() == 0 and literals.len == 0) return ctx.fail(try ctx.child(path, "classes"), .out_of_range, "expected at least one class or literal", .{});
            return .{ .placeholder_literals = .{
                .classes = classes,
                .literals = literals,
                .min_records = try o.optIntIn("min_records", 1, 1, 100_000),
            } };
        },
    }
}

/// An optional list of unique enum names; absent means every name, and an
/// empty list is rejected.
fn enumSetField(comptime E: type, o: Obj, key: []const u8, comptime expected: []const u8) Error!std.EnumSet(E) {
    const v = o.get(key) orelse return .full;
    const items = try o.array(key, v, 1, std.meta.tags(E).len);
    const path = try o.ctx.child(o.path, key);
    var set: std.EnumSet(E) = .empty;
    for (items, 0..) |item, i| {
        const ipath = try o.ctx.index(path, i);
        if (item != .string) return o.ctx.fail(ipath, .wrong_type, "expected string, found {s}", .{typeName(item)});
        const e = E.parse(item.string) orelse return o.ctx.fail(ipath, .invalid_value, "expected " ++ expected, .{});
        if (set.contains(e)) return o.ctx.fail(path, .duplicate_entry, "entry \"{s}\" appears more than once", .{item.string});
        set.insert(e);
    }
    return set;
}

fn appendEnumSet(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, comptime E: type, set: std.EnumSet(E)) !void {
    try buf.append(gpa, '[');
    var first = true;
    for (std.meta.tags(E)) |e| {
        if (!set.contains(e)) continue;
        if (!first) try buf.append(gpa, ',');
        first = false;
        try util.appendJsonString(buf, gpa, @tagName(e));
    }
    try buf.append(gpa, ']');
}

fn validRecordId(s: []const u8) bool {
    return s.len > 0 and s.len <= max_record_id_bytes and !hasControl(s);
}

fn validRelationKind(s: []const u8) bool {
    if (s.len == 0 or s.len > max_id_bytes) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '_' or c == '-')) return false;
    return true;
}

fn collectionList(o: Obj, key: []const u8, min: usize) Error![]const []const u8 {
    const list = try stringList(o, key, min, max_collections);
    const lpath = try o.ctx.child(o.path, key);
    for (list, 0..) |s, i| {
        if (s.len == 0 or s.len > max_collection_bytes or hasControl(s) or std.mem.indexOfScalar(u8, s, '/') != null)
            return o.ctx.fail(try o.ctx.index(lpath, i), .invalid_value, "expected a top-level collection name of 1..{d} bytes without '/' or control characters", .{max_collection_bytes});
    }
    try sortUnique(o, key, list, util.eql);
    return list;
}

fn optStringSet(o: Obj, key: []const u8, max: usize, comptime valid: fn ([]const u8) bool, comptime expected: []const u8) Error![]const []const u8 {
    if (o.get(key) == null) return &.{};
    const list = try stringList(o, key, 0, max);
    const lpath = try o.ctx.child(o.path, key);
    for (list, 0..) |s, i| {
        if (!valid(s)) return o.ctx.fail(try o.ctx.index(lpath, i), .invalid_value, "expected " ++ expected, .{});
    }
    try sortUnique(o, key, list, util.eql);
    return list;
}

fn validSectionTitle(s: []const u8) bool {
    return s.len > 0 and s.len <= inspect.max_section_title_bytes and !hasControl(s) and s[0] != ' ' and s[s.len - 1] != ' ';
}

fn lessMapping(_: void, a: Mapping, b: Mapping) bool {
    return std.mem.order(u8, a.standalone, b.standalone) == .lt;
}

fn parsePopulation(ctx: *Ctx, v: std.json.Value, path: []const u8) Error!PopulationDecl {
    const o = try Obj.of(ctx, v, path);
    try o.closed(&.{ "id", "description", "standalone_collections", "host_collections", "host_sections", "blocks", "parent", "relation_kinds", "mappings" });
    var decl: PopulationDecl = .{
        .id = try idField(o, "id"),
        .description = try descriptionField(o),
        .standalone_collections = try collectionList(o, "standalone_collections", 1),
        .host_collections = try collectionList(o, "host_collections", 1),
        .host_sections = try optStringSet(o, "host_sections", max_host_sections, validSectionTitle, "a heading title of 1..256 bytes without control characters or edge spaces"),
        .parent = try o.optBool("parent", false),
        .relation_kinds = try optStringSet(o, "relation_kinds", max_relation_kinds, validRelationKind, "a relation kind of 1..64 bytes of [a-z0-9_-]"),
    };
    for (decl.host_collections) |c| {
        if (decl.isStandaloneCollection(c)) return ctx.fail(try ctx.child(path, "host_collections"), .invalid_value, "collection \"{s}\" is also a standalone collection", .{c});
    }
    if (o.get("blocks")) |bv| decl.blocks = try parseBlocks(o, bv);
    if (o.get("mappings")) |mv| {
        const mpath = try ctx.child(path, "mappings");
        if (mv != .object) return ctx.fail(mpath, .wrong_type, "expected object, found {s}", .{typeName(mv)});
        if (mv.object.count() > max_mappings) return ctx.fail(mpath, .too_many, "expected at most {d} entries, found {d}", .{ max_mappings, mv.object.count() });
        const list = try ctx.gpa.alloc(Mapping, mv.object.count());
        for (mv.object.keys(), mv.object.values(), list) |k, val, *m| {
            const kpath = try ctx.child(mpath, k);
            if (!validRecordId(k)) return ctx.fail(kpath, .invalid_value, "expected a standalone record id of 1..{d} bytes without control characters", .{max_record_id_bytes});
            if (val != .string) return ctx.fail(kpath, .wrong_type, "expected string, found {s}", .{typeName(val)});
            if (!validRecordId(val.string)) return ctx.fail(kpath, .invalid_value, "expected a host record id of 1..{d} bytes without control characters", .{max_record_id_bytes});
            m.* = .{ .standalone = k, .host = val.string };
        }
        // Keys are unique: the JSON parser rejects duplicate keys.
        std.mem.sort(Mapping, list, {}, lessMapping);
        decl.mappings = list;
    }
    if (!decl.parent and decl.relation_kinds.len == 0 and decl.mappings.len == 0)
        return ctx.fail(path, .invalid_value, "a population needs evidence: parent, relation_kinds, or mappings", .{});
    return decl;
}

fn lessPopulation(_: void, a: PopulationDecl, b: PopulationDecl) bool {
    return std.mem.order(u8, a.id, b.id) == .lt;
}

fn parsePopulations(ctx: *Ctx, root: Obj) Error![]const PopulationDecl {
    const v = root.get("populations") orelse return &.{};
    const items = try root.array("populations", v, 0, max_populations);
    const out = try ctx.gpa.alloc(PopulationDecl, items.len);
    for (items, out, 0..) |item, *decl, i| {
        const path = try ctx.index("$.populations", i);
        decl.* = try parsePopulation(ctx, item, path);
        for (out[0..i], 0..) |prior, j| {
            if (util.eql(prior.id, decl.id)) return ctx.fail(try ctx.child(path, "id"), .duplicate_entry, "population id \"{s}\" is already used by $.populations[{d}]", .{ decl.id, j });
        }
    }
    std.mem.sort(PopulationDecl, out, {}, lessPopulation);
    return out;
}

fn parseRule(ctx: *Ctx, v: std.json.Value, path: []const u8) Error!Rule {
    const o = try Obj.of(ctx, v, path);
    try o.closed(&.{ "id", "description", "module", "module_version", "severity", "blocking", "scope", "params" });
    const id = try idField(o, "id");
    const module_name = try o.string("module", try o.require("module"));
    const module = ModuleId.parse(module_name) orelse
        return ctx.fail(try ctx.child(path, "module"), .unknown_module, "no native module named \"{s}\"", .{module_name});
    const mv = try o.intIn("module_version", try o.require("module_version"), 1, std.math.maxInt(u32));
    if (mv != module.version())
        return ctx.fail(try ctx.child(path, "module_version"), .unsupported_module_version, "{s} implements version {d}, pack requires {d}", .{ module.name(), module.version(), mv });
    return .{
        .id = id,
        .description = try descriptionField(o),
        .severity = try o.optEnum(Severity, "severity", .info, "info, warning"),
        .blocking = try o.optBool("blocking", false),
        .scope = try parseScope(ctx, o.get("scope"), try ctx.child(path, "scope")),
        .params = try parseParams(ctx, module, o.get("params"), try ctx.child(path, "params")),
    };
}

fn rejectBlockScope(ctx: *Ctx, v: std.json.Value, path: []const u8) Error!void {
    if (v != .object) return;
    const scope = v.object.get("scope") orelse return;
    if (scope == .object and scope.object.get("blocks") != null)
        return ctx.fail(try std.fmt.allocPrint(ctx.gpa, "{s}.scope.blocks", .{path}), .invalid_value, "this module does not select blocks: companion-copies compares the blocks its population declares, and section-fingerprints reads headings", .{});
}

fn parseJson(ctx: *Ctx, bytes: []const u8) Error!std.json.Value {
    var scanner = std.json.Scanner.initCompleteInput(ctx.gpa, bytes);
    defer scanner.deinit();
    var json_diag: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&json_diag);
    return std.json.parseFromTokenSourceLeaky(std.json.Value, ctx.gpa, &scanner, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.DuplicateField => ctx.fail("$", .duplicate_key, "duplicate object key at line {d} column {d}", .{ json_diag.getLine(), json_diag.getColumn() }),
        else => ctx.fail("$", .invalid_json, "{s} at line {d} column {d}", .{ @errorName(err), json_diag.getLine(), json_diag.getColumn() }),
    };
}

fn validFindingId(s: []const u8) bool {
    if (s.len != "sha256:".len + 64 or !std.mem.startsWith(u8, s, "sha256:")) return false;
    for (s["sha256:".len..]) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

fn lessException(_: void, a: Exception, b: Exception) bool {
    return std.mem.order(u8, a.id, b.id) == .lt;
}

fn parseExceptions(ctx: *Ctx, root: Obj, rules: []const Rule) Error![]const Exception {
    const v = root.get("exceptions") orelse return &.{};
    const items = try root.array("exceptions", v, 0, max_exceptions);
    const out = try ctx.gpa.alloc(Exception, items.len);
    var ids: std.StringHashMapUnmanaged(usize) = .empty;
    var targets: std.StringHashMapUnmanaged(usize) = .empty;
    for (items, out, 0..) |item, *ex, i| {
        const path = try ctx.index("$.exceptions", i);
        const o = try Obj.of(ctx, item, path);
        try o.closed(&.{ "id", "rule", "finding_id", "reason" });
        const id = try idField(o, "id");
        const rule_id = try idField(o, "rule");
        const rule = for (rules, 0..) |r, ri| {
            if (util.eql(r.id, rule_id)) break ri;
        } else return ctx.fail(try ctx.child(path, "rule"), .unknown_rule, "no rule has id \"{s}\"", .{rule_id});
        const finding_id = try o.string("finding_id", try o.require("finding_id"));
        if (!validFindingId(finding_id)) return ctx.fail(try ctx.child(path, "finding_id"), .invalid_value, "expected sha256: followed by 64 lowercase hex digits", .{});
        const reason = try o.string("reason", try o.require("reason"));
        if (reason.len == 0 or reason.len > max_reason_bytes or hasControl(reason))
            return ctx.fail(try ctx.child(path, "reason"), .invalid_value, "expected 1..{d} bytes without control characters", .{max_reason_bytes});
        ex.* = .{ .id = id, .rule = rule, .finding_id = finding_id, .reason = reason };
        const id_gop = try ids.getOrPut(ctx.gpa, id);
        if (id_gop.found_existing) return ctx.fail(try ctx.child(path, "id"), .duplicate_entry, "exception id \"{s}\" is already used by $.exceptions[{d}]", .{ id, id_gop.value_ptr.* });
        id_gop.value_ptr.* = i;
        const target_gop = try targets.getOrPut(ctx.gpa, try std.fmt.allocPrint(ctx.gpa, "{d}\n{s}", .{ rule, finding_id }));
        if (target_gop.found_existing) return ctx.fail(path, .duplicate_entry, "same rule and finding_id as $.exceptions[{d}]", .{target_gop.value_ptr.*});
        target_gop.value_ptr.* = i;
    }
    std.mem.sort(Exception, out, {}, lessException);
    return out;
}

fn lessContinuity(_: void, a: Continuity, b: Continuity) bool {
    return std.mem.order(u8, a.id, b.id) == .lt;
}

fn parseContinuity(ctx: *Ctx, root: Obj, rules: []const Rule) Error![]const Continuity {
    const v = root.get("continuity") orelse return &.{};
    const items = try root.array("continuity", v, 0, max_continuity);
    const out = try ctx.gpa.alloc(Continuity, items.len);
    for (items, out, 0..) |item, *c, i| {
        const path = try ctx.index("$.continuity", i);
        const o = try Obj.of(ctx, item, path);
        try o.closed(&.{ "id", "rule", "from_instance_digest", "reason" });
        const id = try idField(o, "id");
        const rule_id = try idField(o, "rule");
        const rule = for (rules, 0..) |r, ri| {
            if (util.eql(r.id, rule_id)) break ri;
        } else return ctx.fail(try ctx.child(path, "rule"), .unknown_rule, "no rule has id \"{s}\"", .{rule_id});
        const from = try o.string("from_instance_digest", try o.require("from_instance_digest"));
        if (!validFindingId(from)) return ctx.fail(try ctx.child(path, "from_instance_digest"), .invalid_value, "expected sha256: followed by 64 lowercase hex digits", .{});
        for (rules, 0..) |r, ri| {
            if (util.eql(r.instance_digest, from)) return ctx.fail(try ctx.child(path, "from_instance_digest"), .invalid_value, "is the instance of $.rules[{d}], which is still in this pack", .{ri});
        }
        const reason = try o.string("reason", try o.require("reason"));
        if (reason.len == 0 or reason.len > max_reason_bytes or hasControl(reason))
            return ctx.fail(try ctx.child(path, "reason"), .invalid_value, "expected 1..{d} bytes without control characters", .{max_reason_bytes});
        for (out[0..i], 0..) |prior, j| {
            if (util.eql(prior.id, id)) return ctx.fail(try ctx.child(path, "id"), .duplicate_entry, "continuity id \"{s}\" is already used by $.continuity[{d}]", .{ id, j });
            if (prior.rule == rule) return ctx.fail(try ctx.child(path, "rule"), .duplicate_entry, "rule \"{s}\" already continues an instance in $.continuity[{d}]", .{ rule_id, j });
            if (util.eql(prior.from_instance_digest, from)) return ctx.fail(try ctx.child(path, "from_instance_digest"), .duplicate_entry, "the instance is already continued by $.continuity[{d}]", .{j});
        }
        c.* = .{ .id = id, .rule = rule, .from_instance_digest = from, .reason = reason };
    }
    std.mem.sort(Continuity, out, {}, lessContinuity);
    return out;
}

/// Parse, validate, and canonicalize a rule pack. All returned memory is
/// owned by `gpa` (the CLI passes its process arena). On
/// `error.InvalidRulePack`, `diag` names the first violation.
pub fn parse(gpa: std.mem.Allocator, bytes: []const u8, diag: *Diagnostic) Error!Pack {
    var ctx: Ctx = .{ .gpa = gpa, .diag = diag };
    if (bytes.len > max_pack_bytes) return ctx.fail("$", .too_many, "rule pack exceeds {d} bytes", .{max_pack_bytes});
    const root = try Obj.of(&ctx, try parseJson(&ctx, bytes), "$");

    // Identify the document before judging its keys: a future schema may
    // legitimately carry keys this version does not know.
    const fmt = try root.string("format", try root.require("format"));
    if (!util.eql(fmt, format_id)) return ctx.fail("$.format", .unsupported_format, "expected \"{s}\"", .{format_id});
    const sv = try root.require("schema_version");
    if (sv != .integer or sv.integer < min_schema_version or sv.integer > max_schema_version)
        return ctx.fail("$.schema_version", .unsupported_schema_version, "expected integer {d}..{d}", .{ min_schema_version, max_schema_version });
    ctx.schema_version = @intCast(sv.integer);
    if (ctx.schema_version >= 3) {
        try root.closed(&.{ "format", "schema_version", "pack_id", "pack_version", "description", "rules", "exceptions", "populations", "continuity" });
    } else if (ctx.schema_version == 2) {
        try root.closed(&.{ "format", "schema_version", "pack_id", "pack_version", "description", "rules", "exceptions", "populations" });
    } else try root.closed(&.{ "format", "schema_version", "pack_id", "pack_version", "description", "rules" });

    const pack_id = try idField(root, "pack_id");
    const pack_version = try root.string("pack_version", try root.require("pack_version"));
    if (!validVersion(pack_version)) return ctx.fail("$.pack_version", .invalid_value, "expected 1..{d} bytes of [A-Za-z0-9._+-]", .{max_id_bytes});
    const description = try descriptionField(root);

    ctx.populations = try parsePopulations(&ctx, root);
    const items = try root.array("rules", try root.require("rules"), 1, max_rules);
    const rules = try gpa.alloc(Rule, items.len);
    for (items, 0..) |item, i| {
        const path = try ctx.index("$.rules", i);
        rules[i] = try parseRule(&ctx, item, path);
        if (rules[i].module() == .companion_copies or rules[i].module() == .section_fingerprints) try rejectBlockScope(&ctx, item, path);
        for (rules[0..i], 0..) |prior, j| {
            if (util.eql(prior.id, rules[i].id))
                return ctx.fail(try ctx.child(path, "id"), .duplicate_rule_id, "rule id \"{s}\" is already used by $.rules[{d}]", .{ rules[i].id, j });
        }
        rules[i].instance_digest = try digestOf(gpa, try canonicalInstanceIn(gpa, &rules[i], ctx.populations));
        for (rules[0..i], 0..) |prior, j| {
            if (util.eql(prior.instance_digest, rules[i].instance_digest))
                return ctx.fail(path, .duplicate_rule_instance, "same module, scope, and params as $.rules[{d}]", .{j});
        }
    }

    var pack: Pack = .{
        .schema_version = ctx.schema_version,
        .pack_id = pack_id,
        .pack_version = pack_version,
        .description = description,
        .rules = rules,
        .exceptions = try parseExceptions(&ctx, root, rules),
        .populations = ctx.populations,
        .continuity = try parseContinuity(&ctx, root, rules),
        .canonical = "",
        .digest = "",
    };
    pack.canonical = try canonicalPack(gpa, &pack);
    pack.digest = try digestOf(gpa, pack.canonical);
    return pack;
}

// ---------------------------------------------------------------------------
// Canonical serialization (sorted keys, defaults resolved, no whitespace)
// ---------------------------------------------------------------------------

fn digestOf(gpa: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "sha256:{s}", .{try util.sha256Hex(gpa, bytes)});
}

fn appendStringArray(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, items: []const []const u8) !void {
    try buf.append(gpa, '[');
    for (items, 0..) |s, i| {
        if (i > 0) try buf.append(gpa, ',');
        try util.appendJsonString(buf, gpa, s);
    }
    try buf.append(gpa, ']');
}

fn appendScope(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, scope: Scope) !void {
    // Block names in enum order, which is also their canonical order.
    try buf.appendSlice(gpa, "{\"blocks\":");
    try appendBlocks(buf, gpa, scope.blocks);
    try buf.appendSlice(gpa, ",\"collections\":");
    try appendStringArray(buf, gpa, scope.collections);
    // Empty exclusion lists are omitted, so a rule without exclusions keeps
    // the instance digest it has in a schema 1 pack.
    if (scope.exclude_paths.len > 0) {
        try buf.appendSlice(gpa, ",\"exclude_paths\":");
        try appendStringArray(buf, gpa, scope.exclude_paths);
    }
    if (scope.exclude_records.len > 0) {
        try buf.appendSlice(gpa, ",\"exclude_records\":");
        try appendStringArray(buf, gpa, scope.exclude_records);
    }
    try buf.append(gpa, '}');
}

fn appendBlocks(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, blocks: inspect.BlockSet) !void {
    try buf.append(gpa, '[');
    var first = true;
    for (std.meta.tags(inspect.BlockKind)) |kind| {
        if (blocks.contains(kind)) {
            if (!first) try buf.append(gpa, ',');
            first = false;
            try util.appendJsonString(buf, gpa, kind.jsonName());
        }
    }
    try buf.append(gpa, ']');
}

/// A declaration's canonical object. With `behavior_only`, the description
/// is left out: the result is what a rule instance digest covers.
fn appendPopulation(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, decl: *const PopulationDecl, behavior_only: bool) !void {
    try buf.appendSlice(gpa, "{\"blocks\":");
    try appendBlocks(buf, gpa, decl.blocks);
    if (!behavior_only) if (decl.description) |d| {
        try buf.appendSlice(gpa, ",\"description\":");
        try util.appendJsonString(buf, gpa, d);
    };
    try buf.appendSlice(gpa, ",\"host_collections\":");
    try appendStringArray(buf, gpa, decl.host_collections);
    try buf.appendSlice(gpa, ",\"host_sections\":");
    try appendStringArray(buf, gpa, decl.host_sections);
    try buf.appendSlice(gpa, ",\"id\":");
    try util.appendJsonString(buf, gpa, decl.id);
    try buf.appendSlice(gpa, ",\"mappings\":{");
    for (decl.mappings, 0..) |m, i| {
        if (i > 0) try buf.append(gpa, ',');
        try util.appendJsonString(buf, gpa, m.standalone);
        try buf.append(gpa, ':');
        try util.appendJsonString(buf, gpa, m.host);
    }
    try buf.print(gpa, "}},\"parent\":{},\"relation_kinds\":", .{decl.parent});
    try appendStringArray(buf, gpa, decl.relation_kinds);
    try buf.appendSlice(gpa, ",\"standalone_collections\":");
    try appendStringArray(buf, gpa, decl.standalone_collections);
    try buf.append(gpa, '}');
}

/// `decls` names the pack's declarations. In the pack's canonical form a
/// companion-copies rule lists declaration ids; in its instance object
/// (`expand`) it embeds their behavior, so editing a declaration changes the
/// digest of every rule that reads it.
fn appendParams(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, params: Params, decls: []const PopulationDecl, expand: bool) !void {
    switch (params) {
        .exact_duplicate_passages => |p| try buf.print(gpa, "{{\"min_lines\":{d},\"min_records\":{d}}}", .{ p.min_lines, p.min_records }),
        .repeated_sentences => |p| try buf.print(gpa, "{{\"case_sensitive\":{},\"ignore_emphasis\":{},\"min_occurrences\":{d},\"min_records\":{d},\"min_words\":{d},\"position\":\"{s}\"}}", .{ p.case_sensitive, p.ignore_emphasis, p.min_occurrences, p.min_records, p.min_words, @tagName(p.position) }),
        .literal_inventory => |p| {
            try buf.print(gpa, "{{\"case_sensitive\":{},\"literals\":", .{p.case_sensitive});
            try appendStringArray(buf, gpa, p.literals);
            try buf.print(gpa, ",\"min_occurrences\":{d},\"whole_word\":{}}}", .{ p.min_occurrences, p.whole_word });
        },
        .punctuation_inventory => |p| {
            try buf.appendSlice(gpa, "{\"characters\":");
            try appendStringArray(buf, gpa, p.characters);
            try buf.append(gpa, '}');
        },
        .companion_copies => |p| {
            try buf.appendSlice(gpa, "{\"populations\":[");
            for (p.populations, 0..) |di, i| {
                if (i > 0) try buf.append(gpa, ',');
                if (expand) try appendPopulation(buf, gpa, &decls[di], true) else try util.appendJsonString(buf, gpa, decls[di].id);
            }
            try buf.print(gpa, "],\"report\":\"{s}\"}}", .{@tagName(p.report)});
        },
        .section_fingerprints => |p| try buf.print(gpa, "{{\"max_level\":{d},\"min_level\":{d},\"min_records\":{d},\"titles\":{}}}", .{ p.max_level, p.min_level, p.min_records, p.titles }),
        .phrase_frequency => |p| try buf.print(gpa, "{{\"case_sensitive\":{},\"min_occurrences\":{d},\"min_records\":{d},\"n\":{d}}}", .{ p.case_sensitive, p.min_occurrences, p.min_records, p.n }),
        .near_duplicate_passages => |p| try buf.print(gpa, "{{\"case_sensitive\":{},\"min_similarity\":{d},\"min_words\":{d},\"shingle_words\":{d}}}", .{ p.case_sensitive, p.min_similarity, p.min_words, p.shingle_words }),
        .link_inventory => |p| {
            try buf.appendSlice(gpa, "{\"kinds\":");
            try appendEnumSet(buf, gpa, LinkKind, p.kinds);
            try buf.print(gpa, ",\"min_occurrences\":{d}}}", .{p.min_occurrences});
        },
        .formatting_composition => |p| {
            try buf.appendSlice(gpa, "{\"features\":");
            try appendEnumSet(buf, gpa, Feature, p.features);
            try buf.append(gpa, '}');
        },
        .placeholder_literals => |p| {
            try buf.appendSlice(gpa, "{\"classes\":[");
            var first = true;
            for (std.meta.tags(PlaceholderClass)) |c| {
                if (!p.classes.contains(c)) continue;
                if (!first) try buf.append(gpa, ',');
                first = false;
                try util.appendJsonString(buf, gpa, @tagName(c));
            }
            try buf.appendSlice(gpa, "],\"literals\":");
            try appendStringArray(buf, gpa, p.literals);
            try buf.print(gpa, ",\"min_records\":{d}}}", .{p.min_records});
        },
    }
}

fn appendInstanceFields(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, rule: *const Rule, decls: []const PopulationDecl, expand: bool) !void {
    try buf.appendSlice(gpa, "\"module\":");
    try util.appendJsonString(buf, gpa, rule.module().name());
    try buf.print(gpa, ",\"module_version\":{d},\"params\":", .{rule.module().version()});
    try appendParams(buf, gpa, rule.params, decls, expand);
    try buf.appendSlice(gpa, ",\"scope\":");
    try appendScope(buf, gpa, rule.scope);
}

/// The behavior-only object hashed into `instance_digest`.
pub fn canonicalInstanceIn(gpa: std.mem.Allocator, rule: *const Rule, decls: []const PopulationDecl) ![]const u8 {
    return canonicalInstanceAt(gpa, rule, decls, inspect.semantics_version);
}

/// Inspection semantics version 1 is omitted, so every digest computed
/// before the key existed stays valid until the semantics actually change.
fn canonicalInstanceAt(gpa: std.mem.Allocator, rule: *const Rule, decls: []const PopulationDecl, semantics: u32) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.append(gpa, '{');
    if (semantics != 1) try buf.print(gpa, "\"inspection_semantics\":{d},", .{semantics});
    try appendInstanceFields(&buf, gpa, rule, decls, true);
    try buf.append(gpa, '}');
    return buf.toOwnedSlice(gpa);
}

fn canonicalPack(gpa: std.mem.Allocator, pack: *const Pack) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.append(gpa, '{');
    if (pack.schema_version >= 3) {
        try buf.appendSlice(gpa, "\"continuity\":[");
        for (pack.continuity, 0..) |c, i| {
            if (i > 0) try buf.append(gpa, ',');
            try buf.appendSlice(gpa, "{\"from_instance_digest\":");
            try util.appendJsonString(&buf, gpa, c.from_instance_digest);
            try buf.appendSlice(gpa, ",\"id\":");
            try util.appendJsonString(&buf, gpa, c.id);
            try buf.appendSlice(gpa, ",\"reason\":");
            try util.appendJsonString(&buf, gpa, c.reason);
            try buf.appendSlice(gpa, ",\"rule\":");
            try util.appendJsonString(&buf, gpa, pack.rules[c.rule].id);
            try buf.append(gpa, '}');
        }
        try buf.appendSlice(gpa, "],");
    }
    if (pack.description) |d| {
        try buf.appendSlice(gpa, "\"description\":");
        try util.appendJsonString(&buf, gpa, d);
        try buf.append(gpa, ',');
    }
    if (pack.schema_version >= 2) {
        try buf.appendSlice(gpa, "\"exceptions\":[");
        for (pack.exceptions, 0..) |ex, i| {
            if (i > 0) try buf.append(gpa, ',');
            try buf.appendSlice(gpa, "{\"finding_id\":");
            try util.appendJsonString(&buf, gpa, ex.finding_id);
            try buf.appendSlice(gpa, ",\"id\":");
            try util.appendJsonString(&buf, gpa, ex.id);
            try buf.appendSlice(gpa, ",\"reason\":");
            try util.appendJsonString(&buf, gpa, ex.reason);
            try buf.appendSlice(gpa, ",\"rule\":");
            try util.appendJsonString(&buf, gpa, pack.rules[ex.rule].id);
            try buf.append(gpa, '}');
        }
        try buf.appendSlice(gpa, "],");
    }
    try buf.appendSlice(gpa, "\"format\":");
    try util.appendJsonString(&buf, gpa, format_id);
    try buf.appendSlice(gpa, ",\"pack_id\":");
    try util.appendJsonString(&buf, gpa, pack.pack_id);
    try buf.appendSlice(gpa, ",\"pack_version\":");
    try util.appendJsonString(&buf, gpa, pack.pack_version);
    if (pack.schema_version >= 2) {
        try buf.appendSlice(gpa, ",\"populations\":[");
        for (pack.populations, 0..) |*decl, i| {
            if (i > 0) try buf.append(gpa, ',');
            try appendPopulation(&buf, gpa, decl, false);
        }
        try buf.append(gpa, ']');
    }
    try buf.appendSlice(gpa, ",\"rules\":[");
    for (pack.rules, 0..) |*rule, i| {
        if (i > 0) try buf.append(gpa, ',');
        try buf.print(gpa, "{{\"blocking\":{}", .{rule.blocking});
        if (rule.description) |d| {
            try buf.appendSlice(gpa, ",\"description\":");
            try util.appendJsonString(&buf, gpa, d);
        }
        try buf.appendSlice(gpa, ",\"id\":");
        try util.appendJsonString(&buf, gpa, rule.id);
        try buf.append(gpa, ',');
        try appendInstanceFields(&buf, gpa, rule, pack.populations, false);
        try buf.print(gpa, ",\"severity\":\"{s}\"}}", .{@tagName(rule.severity)});
    }
    try buf.print(gpa, "],\"schema_version\":{d}}}", .{pack.schema_version});
    return buf.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const minimal_rule =
    \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
;

fn packWith(a: std.mem.Allocator, rules_json: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"pack_id\":\"p\",\"pack_version\":\"1\",\"rules\":[{s}]}}", .{rules_json});
}

fn expectRejected(json: []const u8, path: []const u8, code: Code) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidRulePack, parse(arena.allocator(), json, &diag));
    std.testing.expectEqualStrings(path, diag.path) catch |e| {
        std.debug.print("diagnostic: {s}\n", .{try diag.render(arena.allocator())});
        return e;
    };
    try std.testing.expectEqual(code, diag.code);
}

test "minimal pack resolves defaults into canonical bytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packWith(a, minimal_rule), &diag);
    try std.testing.expectEqualStrings(
        \\{"format":"boris-content-audit-rule-pack","pack_id":"p","pack_version":"1","rules":[{"blocking":false,"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]},"scope":{"blocks":["paragraph","blockquote","list_item"],"collections":[]},"severity":"info"}],"schema_version":1}
    , pack.canonical);
    try std.testing.expect(std.mem.startsWith(u8, pack.digest, "sha256:"));
    try std.testing.expectEqual(@as(usize, "sha256:".len + 64), pack.digest.len);
}

test "canonical form is independent of key order, whitespace, and list order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const one = try parse(a,
        \\{"format":"boris-content-audit-rule-pack","schema_version":1,"pack_id":"p","pack_version":"1",
        \\ "rules":[{"id":"lit","module":"text.literal-inventory","module_version":1,
        \\   "scope":{"collections":["b","a"],"blocks":["list_item","paragraph"]},
        \\   "params":{"literals":["zeta","Alpha"],"whole_word":true}}]}
    , &diag);
    const two = try parse(a,
        \\{ "rules" : [ { "params" : { "literals" : [ "Alpha", "zeta" ] , "case_sensitive": false },
        \\   "scope":{"blocks":["paragraph","list_item"],"collections":["a","b"]},
        \\   "module_version":1,"module":"text.literal-inventory","id":"lit" } ],
        \\  "pack_version":"1","pack_id":"p","schema_version":1,"format":"boris-content-audit-rule-pack" }
    , &diag);
    try std.testing.expectEqualStrings(one.canonical, two.canonical);
    try std.testing.expectEqualStrings(one.digest, two.digest);
    try std.testing.expectEqualStrings(one.rules[0].instance_digest, two.rules[0].instance_digest);
}

test "instance digest ignores rule metadata but pack digest does not" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const base = try parse(a, try packWith(a, minimal_rule), &diag);
    const renamed = try parse(a, try packWith(a,
        \\{"id":"other","severity":"warning","blocking":true,"description":"d","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), &diag);
    try std.testing.expectEqualStrings(base.rules[0].instance_digest, renamed.rules[0].instance_digest);
    try std.testing.expect(!util.eql(base.digest, renamed.digest));
    const changed = try parse(a, try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["–"]}}
    ), &diag);
    try std.testing.expect(!util.eql(base.rules[0].instance_digest, changed.rules[0].instance_digest));
}

test "instance digest covers module, version, params, effective scope, and inspection semantics" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packWith(a,
        \\{"id":"s","module":"text.repeated-sentences","module_version":1,"scope":{"collections":["b","a"]},"params":{"min_words":5}}
    ), &diag);
    const rule = &pack.rules[0];
    // Every default is written out, so an omitted param or scope key and its
    // explicit default are one instance.
    try std.testing.expectEqualStrings(
        \\{"module":"text.repeated-sentences","module_version":1,"params":{"case_sensitive":true,"ignore_emphasis":true,"min_occurrences":2,"min_records":2,"min_words":5,"position":"any"},"scope":{"blocks":["paragraph","blockquote","list_item"],"collections":["a","b"]}}
    , try canonicalInstanceIn(a, rule, pack.populations));
    try std.testing.expectEqual(@as(u32, 1), inspect.semantics_version);
    const bumped = try canonicalInstanceAt(a, rule, pack.populations, 2);
    try std.testing.expect(std.mem.startsWith(u8, bumped, "{\"inspection_semantics\":2,\"module\":"));
    try std.testing.expect(!util.eql(rule.instance_digest, try digestOf(a, bumped)));
}

test "every module parses with explicit params" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packWith(a,
        \\{"id":"a","module":"text.exact-duplicate-passages","module_version":1,"params":{"min_lines":3,"min_records":4}},
        \\{"id":"b","module":"text.repeated-sentences","module_version":1,"params":{"min_words":5,"min_records":3,"min_occurrences":3,"position":"block_final","ignore_emphasis":false,"case_sensitive":false}},
        \\{"id":"c","module":"text.literal-inventory","module_version":1,"params":{"literals":["contain"],"case_sensitive":true,"whole_word":false,"min_occurrences":2}},
        \\{"id":"d","module":"text.punctuation-inventory","module_version":1,"params":{"characters":[";","…","—"]}}
    ), &diag);
    try std.testing.expectEqual(@as(usize, 4), pack.rules.len);
    try std.testing.expectEqual(@as(u32, 3), pack.rules[0].params.exact_duplicate_passages.min_lines);
    try std.testing.expectEqual(Position.block_final, pack.rules[1].params.repeated_sentences.position);
    try std.testing.expect(pack.rules[2].params.literal_inventory.case_sensitive);
    try std.testing.expectEqualStrings(";", pack.rules[3].params.punctuation_inventory.characters[0]);
    try std.testing.expectEqualStrings("—", pack.rules[3].params.punctuation_inventory.characters[1]);
}

test "document identity errors are exact" {
    try expectRejected("not json", "$", .invalid_json);
    try expectRejected("[]", "$", .wrong_type);
    try expectRejected("{\"format\":\"x\",\"schema_version\":1}", "$.format", .unsupported_format);
    try expectRejected("{\"schema_version\":1}", "$.format", .missing_key);
    try expectRejected("{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":4}", "$.schema_version", .unsupported_schema_version);
    try expectRejected("{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1.0}", "$.schema_version", .unsupported_schema_version);
    try expectRejected("{\"format\":\"boris-content-audit-rule-pack\",\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1}", "$", .duplicate_key);
}

test "closed objects reject unknown keys at their exact path" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectRejected("{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"extra\":1}", "$.extra", .unknown_key);
    try expectRejected(try packWith(a,
        \\{"id":"r","when":"x","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), "$.rules[0].when", .unknown_key);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"],"regex":"."}}
    ), "$.rules[0].params.regex", .unknown_key);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"paths":[]},"params":{"characters":["—"]}}
    ), "$.rules[0].scope.paths", .unknown_key);
}

test "rule level errors are exact" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectRejected(try packWith(a, ""), "$.rules", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"Bad Id","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), "$.rules[0].id", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.regex","module_version":1}
    ), "$.rules[0].module", .unknown_module);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":2,"params":{"characters":["—"]}}
    ), "$.rules[0].module_version", .unsupported_module_version);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","params":{"characters":["—"]}}
    ), "$.rules[0].module_version", .missing_key);
    try expectRejected(try packWith(a, minimal_rule ++ "," ++ minimal_rule), "$.rules[1].id", .duplicate_rule_id);
    try expectRejected(try packWith(a, minimal_rule ++ "," ++
        \\{"id":"r2","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), "$.rules[1]", .duplicate_rule_instance);
    try expectRejected(try packWith(a,
        \\{"id":"r","severity":"error","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), "$.rules[0].severity", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","blocking":"yes","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]}}
    ), "$.rules[0].blocking", .wrong_type);
}

test "param and scope values are range checked" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.repeated-sentences","module_version":1,"params":{"min_words":0}}
    ), "$.rules[0].params.min_words", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.repeated-sentences","module_version":1,"params":{"min_words":4.5}}
    ), "$.rules[0].params.min_words", .wrong_type);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.repeated-sentences","module_version":1,"params":{"min_words":99999999999999999999999}}
    ), "$.rules[0].params.min_words", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.repeated-sentences","module_version":1,"params":{"position":"last"}}
    ), "$.rules[0].params.position", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.exact-duplicate-passages","module_version":1,"params":{"min_lines":1}}
    ), "$.rules[0].params.min_lines", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.literal-inventory","module_version":1,"params":{"literals":[]}}
    ), "$.rules[0].params.literals", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.literal-inventory","module_version":1,"params":{}}
    ), "$.rules[0].params.literals", .missing_key);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.literal-inventory","module_version":1,"params":{"literals":["Contain","contain"]}}
    ), "$.rules[0].params.literals", .duplicate_entry);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.literal-inventory","module_version":1,"params":{"literals":["ok"," edge"]}}
    ), "$.rules[0].params.literals[1]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["--"]}}
    ), "$.rules[0].params.characters[0]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["a"]}}
    ), "$.rules[0].params.characters[0]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—","—"]}}
    ), "$.rules[0].params.characters", .duplicate_entry);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"collections":["a/b"]},"params":{"characters":["—"]}}
    ), "$.rules[0].scope.collections[0]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"collections":["a","a"]},"params":{"characters":["—"]}}
    ), "$.rules[0].scope.collections", .duplicate_entry);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"blocks":["prose"]},"params":{"characters":["—"]}}
    ), "$.rules[0].scope.blocks[0]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"blocks":[]},"params":{"characters":["—"]}}
    ), "$.rules[0].scope.blocks", .out_of_range);
}

test "rule count and pack size are bounded" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rules: std.ArrayList(u8) = .empty;
    for (0..max_rules + 1) |i| {
        if (i > 0) try rules.append(a, ',');
        try rules.print(a, "{{\"id\":\"r{d}\",\"module\":\"text.exact-duplicate-passages\",\"module_version\":1,\"params\":{{\"min_lines\":{d}}}}}", .{ i, (i % 999) + 2 });
    }
    try expectRejected(try packWith(a, rules.items), "$.rules", .too_many);
    const huge = try a.alloc(u8, max_pack_bytes + 1);
    @memset(huge, ' ');
    try expectRejected(huge, "$", .too_many);
}

test "diagnostic renders path, code, and detail" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.InvalidRulePack, parse(a, try packWith(a,
        \\{"id":"r","module":"text.repeated-sentences","module_version":1,"params":{"min_words":65}}
    ), &diag));
    try std.testing.expectEqualStrings("$.rules[0].params.min_words: out_of_range: expected integer in 1..64, found 65", try diag.render(a));
}

fn packV2(a: std.mem.Allocator, rules_json: []const u8, extra: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":2,\"pack_id\":\"p\",\"pack_version\":\"1\",\"rules\":[{s}]{s}}}", .{ rules_json, extra });
}

const fid_a = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const fid_b = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

test "schema 2 keeps schema 1 rule identity and adds exclusions and exceptions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const v1 = try parse(a, try packWith(a, minimal_rule), &diag);
    const v2 = try parse(a, try packV2(a, minimal_rule, ""), &diag);
    try std.testing.expectEqual(@as(u32, 2), v2.schema_version);
    // Same behavior, same instance digest, so finding ids survive the upgrade.
    try std.testing.expectEqualStrings(v1.rules[0].instance_digest, v2.rules[0].instance_digest);
    try std.testing.expect(!util.eql(v1.digest, v2.digest));

    const scoped = try parse(a, try packV2(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"exclude_records":["x/B","x/A"],"exclude_paths":["x/b.md"]},"params":{"characters":["—"]}}
    ,
        \\,"exceptions":[{"id":"z","rule":"r","finding_id":"
    ++ fid_b ++
        \\","reason":"Reviewed."},{"id":"y","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":"Intentional refrain."}]
    ), &diag);
    try std.testing.expectEqualStrings("x/A", scoped.rules[0].scope.exclude_records[0]);
    // Exclusions change what the rule measures; exceptions do not.
    try std.testing.expect(!util.eql(v1.rules[0].instance_digest, scoped.rules[0].instance_digest));
    try std.testing.expectEqualStrings("y", scoped.exceptions[0].id);
    try std.testing.expectEqualStrings(
        \\{"exceptions":[{"finding_id":"
    ++ fid_a ++
        \\","id":"y","reason":"Intentional refrain.","rule":"r"},{"finding_id":"
    ++ fid_b ++
        \\","id":"z","reason":"Reviewed.","rule":"r"}],"format":"boris-content-audit-rule-pack","pack_id":"p","pack_version":"1","populations":[],"rules":[{"blocking":false,"id":"r","module":"text.punctuation-inventory","module_version":1,"params":{"characters":["—"]},"scope":{"blocks":["paragraph","blockquote","list_item"],"collections":[],"exclude_paths":["x/b.md"],"exclude_records":["x/A","x/B"]},"severity":"info"}],"schema_version":2}
    , scoped.canonical);
}

test "schema 2 keys are rejected in schema 1 packs and validated in schema 2" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const excl_rule =
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"exclude_paths":["a.md"]},"params":{"characters":["—"]}}
    ;
    try expectRejected(try packWith(a, excl_rule), "$.rules[0].scope.exclude_paths", .unknown_key);
    try expectRejected(try std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"exceptions\":[]}}", .{}), "$.exceptions", .unknown_key);
    for ([_][]const u8{ "/a.md", "a/../b.md", "a//b.md", "./a.md", "" }) |bad| {
        try expectRejected(try packV2(a, try std.fmt.allocPrint(a,
            \\{{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{{"exclude_paths":["{s}"]}},"params":{{"characters":["—"]}}}}
        , .{bad}), ""), "$.rules[0].scope.exclude_paths[0]", .invalid_value);
    }
    try expectRejected(try packV2(a,
        \\{"id":"r","module":"text.punctuation-inventory","module_version":1,"scope":{"exclude_records":["a","a"]},"params":{"characters":["—"]}}
    , ""), "$.rules[0].scope.exclude_records", .duplicate_entry);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"nope","finding_id":"
    ++ fid_a ++
        \\","reason":"x"}]
    ), "$.exceptions[0].rule", .unknown_rule);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"sha256:ABC","reason":"x"}]
    ), "$.exceptions[0].finding_id", .invalid_value);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":""}]
    ), "$.exceptions[0].reason", .invalid_value);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"
    ++ fid_a ++
        \\"}]
    ), "$.exceptions[0].reason", .missing_key);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":"x","expires":"never"}]
    ), "$.exceptions[0].expires", .unknown_key);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":"x"},{"id":"e","rule":"r","finding_id":"
    ++ fid_b ++
        \\","reason":"x"}]
    ), "$.exceptions[1].id", .duplicate_entry);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"exceptions":[{"id":"e","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":"x"},{"id":"f","rule":"r","finding_id":"
    ++ fid_a ++
        \\","reason":"x"}]
    ), "$.exceptions[1]", .duplicate_entry);
}

const haiku_decl =
    \\{"id":"haikus","standalone_collections":["haikus"],"host_collections":["mascots"],"host_sections":["Haikus","Haiku Log"],"mappings":{"haikus/HAI-0002":"mascots/M-0002","haikus/HAI-0001":"mascots/M-0001"}}
;
const copies_rule =
    \\{"id":"copies","module":"population.companion-copies","module_version":1,"params":{"populations":["haikus"]}}
;

test "population declarations canonicalize and feed companion-copies instance digests" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packV2(a, copies_rule, ",\"populations\":[" ++ haiku_decl ++ "]"), &diag);
    const decl = pack.populations[0];
    try std.testing.expectEqualStrings("Haiku Log", decl.host_sections[0]);
    try std.testing.expectEqualStrings("haikus/HAI-0001", decl.mappings[0].standalone);
    try std.testing.expectEqualStrings("mascots/M-0002", decl.mappedHost("haikus/HAI-0002").?);
    try std.testing.expect(decl.mappedHost("haikus/HAI-0003") == null);
    try std.testing.expectEqual(Report.divergent, pack.rules[0].params.companion_copies.report);
    try std.testing.expect(std.mem.indexOf(u8, pack.canonical,
        \\"params":{"populations":["haikus"],"report":"divergent"}
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, pack.canonical,
        \\"populations":[{"blocks":["paragraph","blockquote","list_item"],"host_collections":["mascots"],"host_sections":["Haiku Log","Haikus"],"id":"haikus","mappings":{"haikus/HAI-0001":"mascots/M-0001","haikus/HAI-0002":"mascots/M-0002"},"parent":false,"relation_kinds":[],"standalone_collections":["haikus"]}]
    ) != null);

    // Editing the declaration changes the rule's identity; editing only its
    // description does not.
    const described = try parse(a, try packV2(a, copies_rule,
        \\,"populations":[{"id":"haikus","description":"d","standalone_collections":["haikus"],"host_collections":["mascots"],"host_sections":["Haikus","Haiku Log"],"mappings":{"haikus/HAI-0002":"mascots/M-0002","haikus/HAI-0001":"mascots/M-0001"}}]
    ), &diag);
    try std.testing.expectEqualStrings(pack.rules[0].instance_digest, described.rules[0].instance_digest);
    const remapped = try parse(a, try packV2(a, copies_rule,
        \\,"populations":[{"id":"haikus","standalone_collections":["haikus"],"host_collections":["mascots"],"host_sections":["Haikus","Haiku Log"],"mappings":{"haikus/HAI-0002":"mascots/M-0009","haikus/HAI-0001":"mascots/M-0001"}}]
    ), &diag);
    try std.testing.expect(!util.eql(pack.rules[0].instance_digest, remapped.rules[0].instance_digest));
}

test "population declaration errors are exact" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectRejected(try std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"populations\":[]}}", .{}), "$.populations", .unknown_key);
    try expectRejected(try packV2(a, copies_rule, ""), "$.rules[0].params.populations[0]", .unknown_population);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["mascots"]}]
    ), "$.populations[0]", .invalid_value);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["haikus","mascots"],"parent":true}]
    ), "$.populations[0].host_collections", .invalid_value);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["mascots"],"relation_kinds":["Relates To"]}]
    ), "$.populations[0].relation_kinds[0]", .invalid_value);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["mascots"],"mappings":{"haikus/A":7}}]
    ), "$.populations[0].mappings.haikus/A", .wrong_type);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["mascots"],"parent":true,"match":"fuzzy"}]
    ), "$.populations[0].match", .unknown_key);
    try expectRejected(try packV2(a, minimal_rule,
        \\,"populations":[{"id":"p","standalone_collections":["haikus"],"host_collections":["mascots"],"parent":true},{"id":"p","standalone_collections":["limericks"],"host_collections":["mascots"],"parent":true}]
    ), "$.populations[1].id", .duplicate_entry);
    try expectRejected(try packV2(a,
        \\{"id":"copies","module":"population.companion-copies","module_version":1,"scope":{"blocks":["paragraph"]},"params":{"populations":["haikus"]}}
    , ",\"populations\":[" ++ haiku_decl ++ "]"), "$.rules[0].scope.blocks", .invalid_value);
    try expectRejected(try packV2(a,
        \\{"id":"copies","module":"population.companion-copies","module_version":1,"params":{"populations":["haikus"],"report":"some"}}
    , ",\"populations\":[" ++ haiku_decl ++ "]"), "$.rules[0].params.report", .invalid_value);
}

test "section fingerprints params are range checked" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packWith(a,
        \\{"id":"outline","module":"structure.section-fingerprints","module_version":1,"params":{"min_level":1,"max_level":3,"titles":false}}
    ), &diag);
    try std.testing.expectEqual(@as(u8, 3), pack.rules[0].params.section_fingerprints.max_level);
    try std.testing.expect(std.mem.indexOf(u8, pack.canonical,
        \\"params":{"max_level":3,"min_level":1,"min_records":2,"titles":false}
    ) != null);
    try expectRejected(try packWith(a,
        \\{"id":"outline","module":"structure.section-fingerprints","module_version":1,"params":{"min_level":3,"max_level":2}}
    ), "$.rules[0].params.max_level", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"outline","module":"structure.section-fingerprints","module_version":1,"params":{"min_level":7}}
    ), "$.rules[0].params.min_level", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"outline","module":"structure.section-fingerprints","module_version":1,"scope":{"blocks":["heading"]}}
    ), "$.rules[0].scope.blocks", .invalid_value);
}

test "phrase and placeholder params canonicalize and are range checked" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const pack = try parse(a, try packWith(a,
        \\{"id":"p","module":"text.phrase-frequency","module_version":1},
        \\{"id":"q","module":"text.placeholder-literals","module_version":1},
        \\{"id":"r","module":"text.placeholder-literals","module_version":1,"params":{"classes":["template_tokens","todo_markers"],"literals":["ZZ","AA"]}}
    ), &diag);
    try std.testing.expectEqualStrings(
        \\{"module":"text.phrase-frequency","module_version":1,"params":{"case_sensitive":false,"min_occurrences":3,"min_records":2,"n":3},"scope":{"blocks":["paragraph","blockquote","list_item"],"collections":[]}}
    , try canonicalInstanceIn(a, &pack.rules[0], &.{}));
    try std.testing.expect(std.mem.indexOf(u8, pack.canonical,
        \\"params":{"classes":["todo_markers","lorem_ipsum","template_tokens","bracket_placeholders"],"literals":[],"min_records":1}
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, pack.canonical,
        \\"params":{"classes":["todo_markers","template_tokens"],"literals":["AA","ZZ"],"min_records":1}
    ) != null);
    const near = try parse(a, try packWith(a,
        \\{"id":"n","module":"text.near-duplicate-passages","module_version":1}
    ), &diag);
    try std.testing.expect(std.mem.indexOf(u8, near.canonical,
        \\"params":{"case_sensitive":false,"min_similarity":70,"min_words":12,"shingle_words":4}
    ) != null);
    try expectRejected(try packWith(a,
        \\{"id":"n","module":"text.near-duplicate-passages","module_version":1,"params":{"shingle_words":6,"min_words":5}}
    ), "$.rules[0].params.min_words", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"n","module":"text.near-duplicate-passages","module_version":1,"params":{"min_similarity":0}}
    ), "$.rules[0].params.min_similarity", .out_of_range);
    const links = try parse(a, try packWith(a,
        \\{"id":"l","module":"text.link-inventory","module_version":1,"params":{"kinds":["image","link"]}},
        \\{"id":"f","module":"structure.formatting-composition","module_version":1,"params":{"features":["inline.link","block.table"]}}
    ), &diag);
    try std.testing.expect(std.mem.indexOf(u8, links.canonical,
        \\"params":{"kinds":["link","image"],"min_occurrences":1}
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, links.canonical,
        \\"params":{"features":["block.table","inline.link"]}
    ) != null);
    try expectRejected(try packWith(a,
        \\{"id":"l","module":"text.link-inventory","module_version":1,"params":{"kinds":[]}}
    ), "$.rules[0].params.kinds", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"f","module":"structure.formatting-composition","module_version":1,"params":{"features":["inline.bold"]}}
    ), "$.rules[0].params.features[0]", .invalid_value);
    try expectRejected(try packWith(a,
        \\{"id":"p","module":"text.phrase-frequency","module_version":1,"params":{"n":9}}
    ), "$.rules[0].params.n", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"p","module":"text.placeholder-literals","module_version":1,"params":{"classes":[]}}
    ), "$.rules[0].params.classes", .out_of_range);
    try expectRejected(try packWith(a,
        \\{"id":"p","module":"text.placeholder-literals","module_version":1,"params":{"classes":["todo_markers","todo_markers"]}}
    ), "$.rules[0].params.classes", .duplicate_entry);
    try expectRejected(try packWith(a,
        \\{"id":"p","module":"text.placeholder-literals","module_version":1,"params":{"classes":["regex"]}}
    ), "$.rules[0].params.classes[0]", .invalid_value);
}

fn packV3(a: std.mem.Allocator, continuity: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a,
        \\{{"format":"boris-content-audit-rule-pack","schema_version":3,"pack_id":"p","pack_version":"1",
        \\ "rules":[{s},{{"id":"q","module":"text.punctuation-inventory","module_version":1,"params":{{"characters":[";"]}}}}],
        \\ "continuity":{s}}}
    , .{ minimal_rule, continuity });
}

const old_instance = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

test "schema 3 continuity declarations are explicit, unique, and outside instance digests" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var diag: Diagnostic = .{};
    const v1 = try parse(a, try packWith(a, minimal_rule), &diag);
    const v3 = try parse(a, try packV3(a, "[{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"Split from the dash rule.\"}]"), &diag);
    try std.testing.expectEqualStrings(v1.rules[0].instance_digest, v3.rules[0].instance_digest);
    try std.testing.expectEqual(@as(usize, 1), v3.continuity.len);
    try std.testing.expectEqual(@as(usize, 0), v3.continuity[0].rule);
    try std.testing.expect(std.mem.startsWith(u8, v3.canonical, "{\"continuity\":[{\"from_instance_digest\":\"" ++ old_instance ++ "\",\"id\":\"m\",\"reason\":\"Split from the dash rule.\",\"rule\":\"r\"}],"));
    const empty = try parse(a, try packV3(a, "[]"), &diag);
    try std.testing.expect(!util.eql(empty.digest, v3.digest));

    try expectRejected(try std.fmt.allocPrint(a, "{{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":2,\"pack_id\":\"p\",\"pack_version\":\"1\",\"rules\":[{s}],\"continuity\":[]}}", .{minimal_rule}), "$.continuity", .unknown_key);
    const entry = "{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"x\"}";
    try expectRejected(try packV3(a, "[{\"id\":\"m\",\"rule\":\"nope\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"x\"}]"), "$.continuity[0].rule", .unknown_rule);
    try expectRejected(try packV3(a, "[{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"sha256:x\",\"reason\":\"x\"}]"), "$.continuity[0].from_instance_digest", .invalid_value);
    try expectRejected(try packV3(a, "[{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"\"}]"), "$.continuity[0].reason", .invalid_value);
    try expectRejected(try packV3(a, "[{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"x\",\"extra\":1}]"), "$.continuity[0].extra", .unknown_key);
    try expectRejected(try packV3(a, "[" ++ entry ++ "," ++ entry ++ "]"), "$.continuity[1].id", .duplicate_entry);
    try expectRejected(try packV3(a, "[" ++ entry ++ ",{\"id\":\"n\",\"rule\":\"r\",\"from_instance_digest\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"reason\":\"x\"}]"), "$.continuity[1].rule", .duplicate_entry);
    try expectRejected(try packV3(a, "[" ++ entry ++ ",{\"id\":\"n\",\"rule\":\"q\",\"from_instance_digest\":\"" ++ old_instance ++ "\",\"reason\":\"x\"}]"), "$.continuity[1].from_instance_digest", .duplicate_entry);
    // A predecessor still in the pack is not a migration.
    try expectRejected(try packV3(a, try std.fmt.allocPrint(a, "[{{\"id\":\"m\",\"rule\":\"r\",\"from_instance_digest\":\"{s}\",\"reason\":\"x\"}}]", .{v3.rules[1].instance_digest})), "$.continuity[0].from_instance_digest", .invalid_value);
}
