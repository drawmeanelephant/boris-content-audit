//! `baseline.v1.json`: a factual comparison of this run's findings with an
//! earlier `findings.v1.json`. The contract is docs/baselines.md.
//!
//! The comparison classifies observations; it never assigns review state.
//! Open, fixed, snoozed, and wontfix belong to consumers. Findings are
//! matched by rule instance and subject (`finding_id`), never by location,
//! and a changed rule instance is reported as not comparable rather than as
//! resolved and new findings.

const std = @import("std");
const util = @import("util.zig");
const catalog = @import("catalog.zig");
const modules = @import("modules.zig");
const rulepack = @import("rulepack.zig");
const inspect = @import("inspect.zig");
const findings = @import("findings.zig");
const Json = @import("json_writer.zig").Writer;

pub const format_id = "boris-content-audit-baseline";
pub const schema_version: u32 = 1;
pub const file_name = "baseline.v1.json";
pub const max_previous_bytes: usize = util.max_previous_report_bytes;
/// The first findings revision with `evidence_digest` and `provenance`.
pub const min_previous_revision: i64 = 5;

/// What the comparison observed about one finding. Classes are facts about
/// the two documents, not review decisions.
pub const Class = enum {
    /// The rule instance was measured before; this subject was not observed.
    introduced,
    /// Same rule instance and subject, same position-free evidence.
    unchanged,
    /// Same rule instance and subject; measurements, records, sections, or
    /// memberships differ.
    evidence_changed,
    /// The rule instance is still measured; this subject is no longer observed.
    no_longer_observed,
    /// The rule pack no longer measures this: the rule was removed, or a
    /// declared successor's scope excludes a source it was observed in.
    excluded_by_rulepack,
    /// The rule id is the same but its instance (module version, params,
    /// scope, or inspection semantics) changed, so the subject is not compared.
    rule_instance_changed,
    /// The rule instance is new in the pack; nothing earlier to compare with.
    rule_added,
    /// The side where the subject is absent hit the per-rule finding cap, so
    /// its absence is not evidence.
    beyond_finding_cap,
};

/// How a rule relates to the previous document's rules.
pub const RuleStatus = enum {
    /// Same id, same instance digest.
    same,
    /// Same instance digest under a new id: findings stay comparable.
    renamed,
    /// A declared continuity (rule pack schema 3) names a previous instance
    /// of this rule: findings are compared by subject across the migration.
    continued,
    /// Same id, different instance digest, no continuity: not comparable.
    instance_changed,
    /// No previous rule with this instance digest or id.
    added,
    /// A previous rule with no current rule of the same instance or id.
    removed,
};

pub const PrevRule = struct { id: []const u8, instance_digest: []const u8, truncated: bool };

/// Where a previous finding was observed, enough to test a successor
/// rule's scope against it.
pub const PrevOccurrence = struct {
    path: []const u8,
    record_id: ?[]const u8,
    collection: []const u8,
    block: []const u8,
};

pub const PrevMeasurement = struct { name: []const u8, value: i64 };

/// One previous distribution row: the composition of one collection.
pub const PrevRow = struct { collection: []const u8, occurrences: i64, records: i64, inspected_bytes: i64 };

pub const PrevFinding = struct {
    finding_id: []const u8,
    /// Index into `Previous.rules`.
    rule: usize,
    kind: []const u8,
    text: []const u8,
    evidence: []const u8,
    occurrences: []const PrevOccurrence,
    /// In document order.
    measurements: []const PrevMeasurement = &.{},
    distribution: []const PrevRow = &.{},
};

pub const Previous = struct {
    release_id: []const u8,
    revision: ?[]const u8,
    pack_id: []const u8,
    pack_version: []const u8,
    pack_digest: []const u8,
    catalog_digest: []const u8,
    content_digest: []const u8,
    rules: []const PrevRule,
    findings: []const PrevFinding,
};

pub const Code = enum {
    invalid_json,
    unsupported_format,
    unsupported_schema_version,
    unsupported_revision,
    missing_key,
    wrong_type,
    invalid_value,
    duplicate_entry,
    contract_mismatch,
};

/// One exact refusal: `$.rule_pack.pack_id: contract_mismatch: ...`.
pub const Diagnostic = struct {
    path: []const u8 = "$",
    code: Code = .invalid_json,
    detail: []const u8 = "",

    pub fn render(self: *const Diagnostic, gpa: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(gpa, "{s}: {s}: {s}", .{ self.path, @tagName(self.code), self.detail });
    }
};

pub const Error = error{ IncompatibleInput, OutOfMemory };

/// The current run's contract that a previous document must share.
pub const Expect = struct { content_root: []const u8, pack_id: []const u8 };

/// Typed access to an untrusted JSON document; the first violation is
/// recorded in `diag` with its JSON path.
pub const Reader = struct {
    gpa: std.mem.Allocator,
    diag: *Diagnostic,

    pub fn fail(self: *const Reader, path: []const u8, code: Code, comptime fmt: []const u8, args: anytype) Error {
        self.diag.* = .{ .path = path, .code = code, .detail = try std.fmt.allocPrint(self.gpa, fmt, args) };
        return error.IncompatibleInput;
    }

    pub fn at(self: *const Reader, path: []const u8, key: []const u8) Error![]const u8 {
        return std.fmt.allocPrint(self.gpa, "{s}.{s}", .{ path, key });
    }

    pub fn get(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error!std.json.Value {
        return o.get(key) orelse self.fail(try self.at(path, key), .missing_key, "required key is absent", .{});
    }

    pub fn object(self: *const Reader, v: std.json.Value, path: []const u8) Error!std.json.ObjectMap {
        return if (v == .object) v.object else self.fail(path, .wrong_type, "expected object", .{});
    }

    pub fn objectAt(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error!std.json.ObjectMap {
        return self.object(try self.get(o, path, key), try self.at(path, key));
    }

    pub fn array(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error![]const std.json.Value {
        const v = try self.get(o, path, key);
        return if (v == .array) v.array.items else self.fail(try self.at(path, key), .wrong_type, "expected array", .{});
    }

    pub fn string(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error![]const u8 {
        const v = try self.get(o, path, key);
        return if (v == .string) v.string else self.fail(try self.at(path, key), .wrong_type, "expected string", .{});
    }

    pub fn optString(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error!?[]const u8 {
        const v = try self.get(o, path, key);
        return switch (v) {
            .null => null,
            .string => |s| s,
            else => self.fail(try self.at(path, key), .wrong_type, "expected string or null", .{}),
        };
    }

    pub fn integer(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error!i64 {
        const v = try self.get(o, path, key);
        return if (v == .integer) v.integer else self.fail(try self.at(path, key), .wrong_type, "expected integer", .{});
    }

    pub fn boolean(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error!bool {
        const v = try self.get(o, path, key);
        return if (v == .bool) v.bool else self.fail(try self.at(path, key), .wrong_type, "expected boolean", .{});
    }

    pub fn digest(self: *const Reader, o: std.json.ObjectMap, path: []const u8, key: []const u8) Error![]const u8 {
        const s = try self.string(o, path, key);
        if (!validDigest(s)) return self.fail(try self.at(path, key), .invalid_value, "expected sha256: followed by 64 lowercase hex digits", .{});
        return s;
    }
};

fn validDigest(s: []const u8) bool {
    if (s.len != "sha256:".len + 64 or !std.mem.startsWith(u8, s, "sha256:")) return false;
    for (s["sha256:".len..]) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

fn parseMeasurements(r: *const Reader, o: std.json.ObjectMap, path: []const u8) Error![]const PrevMeasurement {
    if (o.get("measurements") == null) return &.{};
    const m = try r.objectAt(o, path, "measurements");
    const mpath = try r.at(path, "measurements");
    const out = try r.gpa.alloc(PrevMeasurement, m.count());
    for (m.keys(), out) |name, *pm| pm.* = .{ .name = name, .value = try r.integer(m, mpath, name) };
    return out;
}

fn parseDistribution(r: *const Reader, o: std.json.ObjectMap, path: []const u8) Error![]const PrevRow {
    if (o.get("distribution") == null) return &.{};
    const items = try r.array(o, path, "distribution");
    const out = try r.gpa.alloc(PrevRow, items.len);
    for (items, out, 0..) |item, *row, i| {
        const p = try std.fmt.allocPrint(r.gpa, "{s}.distribution[{d}]", .{ path, i });
        const ro = try r.object(item, p);
        row.* = .{ .collection = try r.string(ro, p, "collection"), .occurrences = try r.integer(ro, p, "occurrences"), .records = try r.integer(ro, p, "records"), .inspected_bytes = try r.integer(ro, p, "inspected_bytes") };
    }
    return out;
}

fn parseOccurrences(r: *const Reader, o: std.json.ObjectMap, path: []const u8) Error![]const PrevOccurrence {
    const items = try r.array(o, path, "occurrences");
    const out = try r.gpa.alloc(PrevOccurrence, items.len);
    for (items, out, 0..) |item, *occ, i| {
        const p = try std.fmt.allocPrint(r.gpa, "{s}.occurrences[{d}]", .{ path, i });
        const oo = try r.object(item, p);
        occ.* = .{ .path = try r.string(oo, p, "path"), .record_id = try r.optString(oo, p, "record_id"), .collection = try r.string(oo, p, "collection"), .block = try r.string(oo, p, "block") };
    }
    return out;
}

/// Parse and validate an earlier `findings.v1.json`. The document must be a
/// findings document of revision 5 or later over the same content root and
/// rule pack id, and every finding id must be the hash of its rule instance
/// and subject. On `error.IncompatibleInput`, `diag` names the first
/// violation.
pub fn parsePrevious(gpa: std.mem.Allocator, bytes: []const u8, expect: Expect, diag: *Diagnostic) Error!Previous {
    const r: Reader = .{ .gpa = gpa, .diag = diag };
    const input = util.encodeJsonSurrogateescapeInput(gpa, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return r.fail("$", .invalid_json, "{s}", .{@errorName(err)}),
    };
    var value = std.json.parseFromSliceLeaky(std.json.Value, gpa, input, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return r.fail("$", .invalid_json, "{s}", .{@errorName(err)}),
    };
    try util.decodeJsonSurrogateescapeStrings(gpa, &value);
    const root = try r.object(value, "$");

    const fmt = try r.string(root, "$", "format");
    if (!util.eql(fmt, findings.format_id)) return r.fail("$.format", .unsupported_format, "expected \"{s}\", found \"{s}\"", .{ findings.format_id, fmt });
    const sv = try r.integer(root, "$", "schema_version");
    if (sv != findings.schema_version) return r.fail("$.schema_version", .unsupported_schema_version, "expected {d}, found {d}", .{ findings.schema_version, sv });
    const provenance = root.get("provenance") orelse
        return r.fail("$.provenance", .unsupported_revision, "findings revision {d} or later is required (it adds evidence_digest and provenance); regenerate the previous findings with this release", .{min_previous_revision});
    const prov = try r.object(provenance, "$.provenance");
    const engine = try r.objectAt(prov, "$.provenance", "engine");
    const revision = try r.integer(engine, "$.provenance.engine", "findings_revision");
    if (revision < min_previous_revision) return r.fail("$.provenance.engine.findings_revision", .unsupported_revision, "expected {d} or later, found {d}", .{ min_previous_revision, revision });

    const source = try r.objectAt(root, "$", "source");
    const content_root = try r.string(source, "$.source", "content_root");
    if (!util.eql(content_root, expect.content_root)) return r.fail("$.source.content_root", .contract_mismatch, "previous \"{s}\", current \"{s}\"", .{ content_root, expect.content_root });
    const family = try r.string(source, "$.source", "page_family");
    if (!util.eql(family, "markdown")) return r.fail("$.source.page_family", .contract_mismatch, "previous \"{s}\", current \"markdown\"", .{family});
    const pack = try r.objectAt(root, "$", "rule_pack");
    const pack_id = try r.string(pack, "$.rule_pack", "pack_id");
    if (!util.eql(pack_id, expect.pack_id)) return r.fail("$.rule_pack.pack_id", .contract_mismatch, "previous \"{s}\", current \"{s}\"", .{ pack_id, expect.pack_id });

    const rule_items = try r.array(root, "$", "rules");
    const rules = try gpa.alloc(PrevRule, rule_items.len);
    var rule_of: std.StringHashMapUnmanaged(usize) = .empty;
    for (rule_items, rules, 0..) |item, *rule, i| {
        const path = try std.fmt.allocPrint(gpa, "$.rules[{d}]", .{i});
        const o = try r.object(item, path);
        rule.* = .{ .id = try r.string(o, path, "id"), .instance_digest = try r.digest(o, path, "instance_digest"), .truncated = try r.boolean(o, path, "findings_truncated") };
        const gop = try rule_of.getOrPut(gpa, rule.instance_digest);
        if (gop.found_existing) return r.fail(try r.at(path, "instance_digest"), .duplicate_entry, "same instance as $.rules[{d}]", .{gop.value_ptr.*});
        gop.value_ptr.* = i;
    }

    const finding_items = try r.array(root, "$", "findings");
    const out = try gpa.alloc(PrevFinding, finding_items.len);
    var seen: std.StringHashMapUnmanaged(usize) = .empty;
    for (finding_items, out, 0..) |item, *f, i| {
        const path = try std.fmt.allocPrint(gpa, "$.findings[{d}]", .{i});
        const o = try r.object(item, path);
        const instance = try r.digest(o, path, "rule_instance_digest");
        const subject = try r.objectAt(o, path, "subject");
        const subject_path = try r.at(path, "subject");
        f.* = .{
            .finding_id = try r.digest(o, path, "finding_id"),
            .rule = rule_of.get(instance) orelse return r.fail(try r.at(path, "rule_instance_digest"), .invalid_value, "no rule in $.rules has this instance digest", .{}),
            .kind = try r.string(subject, subject_path, "kind"),
            .text = try r.string(subject, subject_path, "text"),
            .evidence = try r.digest(o, path, "evidence_digest"),
            .occurrences = try parseOccurrences(&r, o, path),
            .measurements = try parseMeasurements(&r, o, path),
            .distribution = try parseDistribution(&r, o, path),
        };
        if (!util.eql(f.finding_id, try findings.findingIdOf(gpa, instance, f.kind, f.text)))
            return r.fail(try r.at(path, "finding_id"), .invalid_value, "is not the digest of its rule instance and subject", .{});
        const gop = try seen.getOrPut(gpa, f.finding_id);
        if (gop.found_existing) return r.fail(try r.at(path, "finding_id"), .duplicate_entry, "same finding as $.findings[{d}]", .{gop.value_ptr.*});
        gop.value_ptr.* = i;
    }

    return .{
        .release_id = try r.string(engine, "$.provenance.engine", "release_id"),
        .revision = try r.optString(source, "$.source", "revision"),
        .pack_id = pack_id,
        .pack_version = try r.string(pack, "$.rule_pack", "pack_version"),
        .pack_digest = try r.digest(pack, "$.rule_pack", "digest"),
        .catalog_digest = try r.digest(prov, "$.provenance", "catalog_digest"),
        .content_digest = try r.digest(prov, "$.provenance", "content_digest"),
        .rules = rules,
        .findings = out,
    };
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

pub const RuleRow = struct {
    status: RuleStatus,
    continuity: ?usize = null,
    /// Index into `pack.rules`; null for a removed rule.
    rule: ?usize,
    /// Index into `Previous.rules`; null for an added rule.
    prev: ?usize,
};

pub const Entry = struct {
    class: Class,
    /// Index into `pack.continuity` when the match crossed a declared migration.
    continuity: ?usize = null,
    rule: ?usize,
    prev_rule: ?usize,
    kind: []const u8,
    text: []const u8,
    finding_id: ?[]const u8 = null,
    prev_finding_id: ?[]const u8 = null,
    evidence: ?[]const u8 = null,
    prev_evidence: ?[]const u8 = null,
    /// `evidence_changed` entries: the current finding and the previous
    /// one, whose measured composition the entry compares.
    current: ?*const modules.Finding = null,
    previous: ?*const PrevFinding = null,
};

pub const Comparison = struct {
    rules: []const RuleRow,
    /// Parallel to `pack.continuity`: whether the predecessor instance is in
    /// the previous document.
    continuity_matched: []const bool,
    entries: []const Entry,
    counts: std.EnumArray(Class, u64),
};

/// Classify every current and previous finding. Current findings come
/// first, in document order, then previous findings that matched nothing,
/// in their document order.
pub fn compare(gpa: std.mem.Allocator, pack: *const rulepack.Pack, result: *const modules.Result, ids: []const []const findings.Identity, prev: *const Previous) !Comparison {
    var prev_by_digest: std.StringHashMapUnmanaged(usize) = .empty;
    var prev_by_id: std.StringHashMapUnmanaged(usize) = .empty;
    for (prev.rules, 0..) |p, i| {
        try prev_by_digest.put(gpa, p.instance_digest, i);
        try prev_by_id.put(gpa, p.id, i);
    }
    var prev_by_finding: std.StringHashMapUnmanaged(usize) = .empty;
    for (prev.findings, 0..) |f, i| try prev_by_finding.put(gpa, f.finding_id, i);

    // Per previous rule: the current rule its findings compare with, or the
    // current rule that shares only its id.
    const successor = try gpa.alloc(?usize, prev.rules.len);
    const same_id = try gpa.alloc(?usize, prev.rules.len);
    @memset(successor, null);
    @memset(same_id, null);

    const declared = try gpa.alloc(?usize, pack.rules.len);
    @memset(declared, null);
    const continuity_matched = try gpa.alloc(bool, pack.continuity.len);
    @memset(continuity_matched, false);
    for (pack.continuity, 0..) |c, ci| declared[c.rule] = ci;

    var rows: std.ArrayList(RuleRow) = .empty;
    const pred = try gpa.alloc(?usize, pack.rules.len);
    const via = try gpa.alloc(?usize, pack.rules.len);
    for (pack.rules, 0..) |rule, ri| {
        pred[ri] = null;
        via[ri] = null;
        if (prev_by_digest.get(rule.instance_digest)) |p| {
            pred[ri] = p;
            successor[p] = ri;
            try rows.append(gpa, .{ .status = if (util.eql(prev.rules[p].id, rule.id)) .same else .renamed, .rule = ri, .prev = p });
        } else if (if (declared[ri]) |ci| prev_by_digest.get(pack.continuity[ci].from_instance_digest) else null) |p| {
            pred[ri] = p;
            via[ri] = declared[ri];
            successor[p] = ri;
            continuity_matched[declared[ri].?] = true;
            try rows.append(gpa, .{ .status = .continued, .continuity = declared[ri], .rule = ri, .prev = p });
        } else if (prev_by_id.get(rule.id)) |p| {
            same_id[p] = ri;
            try rows.append(gpa, .{ .status = .instance_changed, .rule = ri, .prev = p });
        } else try rows.append(gpa, .{ .status = .added, .rule = ri, .prev = null });
    }
    for (prev.rules, 0..) |_, p| {
        if (successor[p] == null and same_id[p] == null) try rows.append(gpa, .{ .status = .removed, .rule = null, .prev = p });
    }

    var counts: std.EnumArray(Class, u64) = .initFill(0);
    var entries: std.ArrayList(Entry) = .empty;
    const matched = try gpa.alloc(bool, prev.findings.len);
    @memset(matched, false);
    for (pack.rules, result.rules, ids, 0..) |rule, r, rule_ids, ri| {
        for (r.findings, rule_ids) |*f, ident| {
            var e: Entry = .{ .class = .rule_added, .rule = ri, .prev_rule = null, .kind = @tagName(f.subject_kind), .text = f.subject, .finding_id = ident.id, .evidence = ident.evidence };
            if (pred[ri]) |p| {
                e.prev_rule = p;
                e.continuity = via[ri];
                const key = try findings.findingIdOf(gpa, prev.rules[p].instance_digest, e.kind, e.text);
                if (prev_by_finding.get(key)) |pi| {
                    matched[pi] = true;
                    e.prev_finding_id = prev.findings[pi].finding_id;
                    e.prev_evidence = prev.findings[pi].evidence;
                    e.class = if (util.eql(ident.evidence, prev.findings[pi].evidence)) .unchanged else .evidence_changed;
                    if (e.class == .evidence_changed) {
                        e.current = f;
                        e.previous = &prev.findings[pi];
                    }
                } else e.class = if (prev.rules[p].truncated) .beyond_finding_cap else .introduced;
            } else if (prev_by_id.get(rule.id)) |p| {
                e.prev_rule = p;
                e.class = .rule_instance_changed;
            }
            counts.getPtr(e.class).* += 1;
            try entries.append(gpa, e);
        }
    }
    for (prev.findings, matched) |f, hit| {
        if (hit) continue;
        var e: Entry = .{ .class = .excluded_by_rulepack, .rule = null, .prev_rule = f.rule, .kind = f.kind, .text = f.text, .prev_finding_id = f.finding_id, .prev_evidence = f.evidence };
        if (successor[f.rule]) |ri| {
            e.rule = ri;
            e.continuity = via[ri];
            e.class = if (result.rules[ri].candidates > result.rules[ri].findings.len)
                .beyond_finding_cap
            else if (via[ri] != null and outsideSuccessor(&pack.rules[ri], f))
                .excluded_by_rulepack
            else
                .no_longer_observed;
        } else if (same_id[f.rule]) |ri| {
            e.rule = ri;
            e.class = .rule_instance_changed;
        }
        counts.getPtr(e.class).* += 1;
        try entries.append(gpa, e);
    }
    return .{ .rules = rows.items, .continuity_matched = continuity_matched, .entries = entries.items, .counts = counts };
}

/// Whether a declared successor no longer measures what the predecessor
/// observed: an inventory subject it no longer lists, or a source or block
/// kind its scope excludes. Only a continued rule can differ in parameters
/// or scope from the instance that observed the finding.
fn outsideSuccessor(rule: *const rulepack.Rule, f: PrevFinding) bool {
    switch (rule.params) {
        .literal_inventory => |p| if (!contains(p.literals, f.text)) return true,
        .punctuation_inventory => |p| if (!contains(p.characters, f.text)) return true,
        else => {},
    }
    const reads_blocks = rule.module() != .companion_copies and rule.module() != .section_fingerprints;
    for (f.occurrences) |o| {
        if (!rule.scope.includesCollection(o.collection)) return true;
        if (rulepack.containsSorted(rule.scope.exclude_paths, o.path)) return true;
        if (o.record_id) |id| if (rulepack.containsSorted(rule.scope.exclude_records, id)) return true;
        if (reads_blocks) {
            const kind = for (std.meta.tags(inspect.BlockKind)) |k| {
                if (util.eql(k.jsonName(), o.block)) break k;
            } else return true;
            if (!rule.scope.blocks.contains(kind)) return true;
        }
    }
    return false;
}

fn contains(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (util.eql(x, s)) return true;
    return false;
}

// ---------------------------------------------------------------------------
// Document
// ---------------------------------------------------------------------------

pub const Current = struct {
    catalog_digest: []const u8,
    content_digest: []const u8,
    revision: ?[]const u8,
    invocation: []const u8,
};

fn emitSide(j: *Json, release_id: []const u8, revision: ?[]const u8, pack_id: []const u8, pack_version: []const u8, pack_digest: []const u8, catalog_digest: []const u8, content_digest: []const u8, finding_count: u64) !void {
    try j.open('{');
    try j.field("release_id", release_id);
    try j.field("revision", revision);
    try j.key("rule_pack");
    try j.openCompact('{');
    try j.field("pack_id", pack_id);
    try j.field("pack_version", pack_version);
    try j.field("digest", pack_digest);
    try j.close('}');
    try j.field("catalog_digest", catalog_digest);
    try j.field("content_digest", content_digest);
    try j.field("findings", finding_count);
    try j.close('}');
}

pub fn emit(gpa: std.mem.Allocator, pack: *const rulepack.Pack, result: *const modules.Result, prev: *const Previous, cmp: *const Comparison, cur: Current) ![]u8 {
    var current_findings: u64 = 0;
    for (result.rules) |r| current_findings += r.findings.len;
    var j: Json = .{ .gpa = gpa };
    try j.open('{');
    try j.field("format", format_id);
    try j.field("schema_version", schema_version);
    try j.key("tool");
    try j.openCompact('{');
    try j.field("release_id", util.release_id);
    try j.field("version", util.audit_tool_version);
    try j.close('}');
    try j.field("invocation", cur.invocation);
    try j.key("previous");
    try emitSide(&j, prev.release_id, prev.revision, prev.pack_id, prev.pack_version, prev.pack_digest, prev.catalog_digest, prev.content_digest, prev.findings.len);
    try j.key("current");
    try emitSide(&j, util.release_id, cur.revision, pack.pack_id, pack.pack_version, pack.digest, cur.catalog_digest, cur.content_digest, current_findings);
    try j.key("changed");
    try j.openCompact('{');
    try j.field("engine", !util.eql(prev.release_id, util.release_id));
    try j.field("rule_pack", !util.eql(prev.pack_digest, pack.digest));
    try j.field("catalog", !util.eql(prev.catalog_digest, cur.catalog_digest));
    try j.field("content", !util.eql(prev.content_digest, cur.content_digest));
    try j.close('}');

    try j.key("rules");
    try j.open('[');
    for (cmp.rules) |row| {
        const rule: ?*const rulepack.Rule = if (row.rule) |ri| &pack.rules[ri] else null;
        const p: ?*const PrevRule = if (row.prev) |pi| &prev.rules[pi] else null;
        try j.openCompact('{');
        try j.field("status", @tagName(row.status));
        try j.field("continuity", if (row.continuity) |ci| pack.continuity[ci].id else null);
        try j.field("rule_id", if (rule) |x| x.id else null);
        try j.field("previous_rule_id", if (p) |x| x.id else null);
        try j.field("instance_digest", if (rule) |x| x.instance_digest else null);
        try j.field("previous_instance_digest", if (p) |x| x.instance_digest else null);
        try j.close('}');
    }
    try j.close(']');

    try j.key("continuity");
    try j.open('[');
    for (pack.continuity, cmp.continuity_matched) |c, hit| {
        try j.openCompact('{');
        try j.field("id", c.id);
        try j.field("rule_id", pack.rules[c.rule].id);
        try j.field("from_instance_digest", c.from_instance_digest);
        try j.field("reason", c.reason);
        try j.field("matched", hit);
        try j.close('}');
    }
    try j.close(']');

    try j.key("summary");
    try j.openCompact('{');
    for (std.meta.tags(Class)) |c| try j.field(@tagName(c), cmp.counts.get(c));
    try j.close('}');

    try j.key("findings");
    try j.open('[');
    for (cmp.entries) |e| {
        try j.openCompact('{');
        try j.field("class", @tagName(e.class));
        try j.field("rule_id", if (e.rule) |ri| pack.rules[ri].id else null);
        try j.field("previous_rule_id", if (e.prev_rule) |pi| prev.rules[pi].id else null);
        try j.key("subject");
        try j.openCompact('{');
        try j.field("kind", e.kind);
        try j.field("text", e.text);
        try j.close('}');
        try j.field("finding_id", e.finding_id);
        try j.field("previous_finding_id", e.prev_finding_id);
        try j.field("evidence_digest", e.evidence);
        try j.field("previous_evidence_digest", e.prev_evidence);
        try j.field("continuity", if (e.continuity) |ci| pack.continuity[ci].id else null);
        try j.key("composition");
        if (e.current) |cur_f| try emitComposition(&j, cur_f, e.previous.?) else try j.optStr(null);
        try j.close('}');
    }
    try j.close(']');
    try j.close('}');
    try j.buf.append(gpa, '\n');
    return j.buf.toOwnedSlice(gpa);
}

fn prevMeasurement(list: []const PrevMeasurement, name: []const u8) ?i64 {
    for (list) |m| if (util.eql(m.name, name)) return m.value;
    return null;
}

fn prevRow(rows: []const PrevRow, collection: []const u8) ?PrevRow {
    for (rows) |row| if (util.eql(row.collection, collection)) return row;
    return null;
}

fn emitValue(j: *Json, name: []const u8, v: ?i64) !void {
    try j.key(name);
    if (v) |n| try j.int(n) else try j.optStr(null);
}

fn emitDelta(j: *Json, previous: ?i64, current: ?i64) !void {
    try emitValue(j, "previous", previous);
    try emitValue(j, "current", current);
    try emitValue(j, "delta", (current orelse 0) - (previous orelse 0));
}

/// How the measured composition of a finding moved between the two runs:
/// every measurement and every distribution row whose value differs, with
/// the previous value, the current value, and the difference. Names and
/// collections present on one side only have `null` on the other.
fn emitComposition(j: *Json, cur: *const modules.Finding, prev: *const PrevFinding) !void {
    try j.openCompact('{');
    try j.key("measurements");
    try j.open('[');
    for (cur.measurements) |m| {
        const before = prevMeasurement(prev.measurements, m.name);
        const now: i64 = @intCast(m.value);
        if (before != null and before.? == now) continue;
        try j.openCompact('{');
        try j.field("name", m.name);
        try emitDelta(j, before, now);
        try j.close('}');
    }
    for (prev.measurements) |pm| {
        const present = for (cur.measurements) |m| {
            if (util.eql(m.name, pm.name)) break true;
        } else false;
        if (present) continue;
        try j.openCompact('{');
        try j.field("name", pm.name);
        try emitDelta(j, pm.value, null);
        try j.close('}');
    }
    try j.close(']');
    try j.key("distribution");
    try j.open('[');
    for (cur.by_collection) |row| {
        const before = prevRow(prev.distribution, row.collection);
        if (before) |b| if (b.occurrences == row.occurrences and b.records == row.records and b.inspected_bytes == row.inspected_bytes) continue;
        try emitRow(j, row.collection, before, row);
    }
    for (prev.distribution) |b| {
        const present = for (cur.by_collection) |row| {
            if (util.eql(row.collection, b.collection)) break true;
        } else false;
        if (!present) try emitRow(j, b.collection, b, null);
    }
    try j.close(']');
    try j.close('}');
}

fn emitRow(j: *Json, collection: []const u8, before: ?PrevRow, now: ?modules.CollectionStats) !void {
    try j.openCompact('{');
    try j.field("collection", collection);
    inline for (.{ "occurrences", "records", "inspected_bytes" }) |name| {
        try j.key(name);
        try j.openCompact('{');
        try emitDelta(j, if (before) |b| @field(b, name) else null, if (now) |n| @as(i64, @intCast(@field(n, name))) else null);
        try j.close('}');
    }
    try j.close('}');
}

test "previous findings contract is checked before comparison" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const expect: Expect = .{ .content_root = "content", .pack_id = "p" };
    const Case = struct { json: []const u8, path: []const u8, code: Code };
    const zero = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const cases = [_]Case{
        .{ .json = "[", .path = "$", .code = .invalid_json },
        .{ .json = "{\"format\":\"boris-content-audit-report\"}", .path = "$.format", .code = .unsupported_format },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":2}", .path = "$.schema_version", .code = .unsupported_schema_version },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":1}", .path = "$.provenance", .code = .unsupported_revision },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":1,\"provenance\":{\"engine\":{\"findings_revision\":4}}}", .path = "$.provenance.engine.findings_revision", .code = .unsupported_revision },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":1,\"provenance\":{\"engine\":{\"findings_revision\":5}},\"source\":{\"content_root\":\"site\"}}", .path = "$.source.content_root", .code = .contract_mismatch },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":1,\"provenance\":{\"engine\":{\"findings_revision\":5}},\"source\":{\"content_root\":\"content\",\"page_family\":\"markdown\"},\"rule_pack\":{\"pack_id\":\"q\"}}", .path = "$.rule_pack.pack_id", .code = .contract_mismatch },
        .{ .json = "{\"format\":\"boris-content-audit-findings\",\"schema_version\":1,\"provenance\":{\"engine\":{\"findings_revision\":5}},\"source\":{\"content_root\":\"content\",\"page_family\":\"markdown\"},\"rule_pack\":{\"pack_id\":\"p\"},\"rules\":[{\"id\":\"r\",\"instance_digest\":\"" ++ zero ++ "\",\"findings_truncated\":false}],\"findings\":[{\"finding_id\":\"" ++ zero ++ "\",\"rule_instance_digest\":\"" ++ zero ++ "\",\"subject\":{\"kind\":\"literal\",\"text\":\"x\"},\"evidence_digest\":\"" ++ zero ++ "\",\"occurrences\":[]}]}", .path = "$.findings[0].finding_id", .code = .invalid_value },
    };
    for (cases) |c| {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.IncompatibleInput, parsePrevious(a, c.json, expect, &diag));
        try std.testing.expectEqualStrings(c.path, diag.path);
        try std.testing.expectEqual(c.code, diag.code);
    }
}

test "an absence on a side that hit the finding cap is not evidence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var pdiag: rulepack.Diagnostic = .{};
    const pack = try rulepack.parse(a,
        \\{"format":"boris-content-audit-rule-pack","schema_version":1,"pack_id":"p","pack_version":"1",
        \\ "rules":[{"id":"r","module":"text.literal-inventory","module_version":1,"params":{"literals":["a","b"]}}]}
    , &pdiag);
    const digest = pack.rules[0].instance_digest;
    const kept: modules.Finding = .{ .subject_kind = .literal, .subject = "a", .occurrence_count = 1, .record_count = 1, .measurements = &.{}, .occurrences = &.{} };
    const result: modules.Result = .{ .indexes = undefined, .rules = &.{.{ .findings = &.{kept}, .candidates = 2 }} };
    const ids: []const []const findings.Identity = &.{&.{.{ .id = try findings.findingIdOf(a, digest, "literal", "a"), .evidence = "e" }}};
    const prev_finding: PrevFinding = .{ .finding_id = try findings.findingIdOf(a, digest, "literal", "b"), .rule = 0, .kind = "literal", .text = "b", .evidence = "e", .occurrences = &.{} };
    var prev: Previous = .{ .release_id = "", .revision = null, .pack_id = "p", .pack_version = "1", .pack_digest = "", .catalog_digest = "", .content_digest = "", .rules = &.{.{ .id = "r", .instance_digest = digest, .truncated = true }}, .findings = &.{prev_finding} };
    const both = try compare(a, &pack, &result, ids, &prev);
    try std.testing.expectEqual(Class.beyond_finding_cap, both.entries[0].class);
    try std.testing.expectEqual(Class.beyond_finding_cap, both.entries[1].class);
    // Without either cap the same documents are introduced / no longer observed.
    prev.rules = &.{.{ .id = "r", .instance_digest = digest, .truncated = false }};
    const uncapped: modules.Result = .{ .indexes = undefined, .rules = &.{.{ .findings = &.{kept}, .candidates = 1 }} };
    const plain = try compare(a, &pack, &uncapped, ids, &prev);
    try std.testing.expectEqual(Class.introduced, plain.entries[0].class);
    try std.testing.expectEqual(Class.no_longer_observed, plain.entries[1].class);
}

test "composition lists only measurements and collections that moved" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cur: modules.Finding = .{
        .subject_kind = .character,
        .subject = "\u{2014}",
        .occurrence_count = 7,
        .record_count = 3,
        .measurements = &.{ .{ .name = "occurrences", .value = 7 }, .{ .name = "records", .value = 3 } },
        .by_collection = &.{ .{ .collection = "haikus", .occurrences = 2, .records = 1, .inspected_bytes = 40 }, .{ .collection = "lorelog", .occurrences = 5, .records = 2, .inspected_bytes = 90 } },
        .occurrences = &.{},
    };
    const prev: PrevFinding = .{
        .finding_id = "",
        .rule = 0,
        .kind = "character",
        .text = "\u{2014}",
        .evidence = "",
        .occurrences = &.{},
        .measurements = &.{ .{ .name = "occurrences", .value = 9 }, .{ .name = "records", .value = 3 }, .{ .name = "retired", .value = 1 } },
        .distribution = &.{ .{ .collection = "haikus", .occurrences = 2, .records = 1, .inspected_bytes = 40 }, .{ .collection = "lorelog", .occurrences = 6, .records = 2, .inspected_bytes = 95 }, .{ .collection = "posts", .occurrences = 1, .records = 1, .inspected_bytes = 10 } },
    };
    var j: Json = .{ .gpa = a };
    try emitComposition(&j, &cur, &prev);
    try std.testing.expectEqualStrings(
        \\{"measurements": [{"name": "occurrences", "previous": 9, "current": 7, "delta": -2}, {"name": "retired", "previous": 1, "current": null, "delta": -1}], "distribution": [{"collection": "lorelog", "occurrences": {"previous": 6, "current": 5, "delta": -1}, "records": {"previous": 2, "current": 2, "delta": 0}, "inspected_bytes": {"previous": 95, "current": 90, "delta": -5}}, {"collection": "posts", "occurrences": {"previous": 1, "current": null, "delta": -1}, "records": {"previous": 1, "current": null, "delta": -1}, "inspected_bytes": {"previous": 10, "current": null, "delta": -10}}]}
    , j.buf.items);
}
