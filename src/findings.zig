//! `findings.v1.json`: the deterministic evidence document of the generic
//! audit. The contract is docs/generic-audit.md.
//!
//! The document depends only on the rule pack, the audited source bytes and
//! paths, the explicit CLI inputs, and the tool release: no clock, host
//! path, or environment value is written, so repeat runs are byte-identical.

const std = @import("std");
const util = @import("util.zig");
const catalog = @import("catalog.zig");
const inspect = @import("inspect.zig");
const indexes = @import("indexes.zig");
const modules = @import("modules.zig");
const rulepack = @import("rulepack.zig");
const populations = @import("populations.zig");

pub const format_id = "boris-content-audit-findings";
pub const schema_version: u32 = 1;
/// The additive revision of `findings.v1.json` this build writes (the table
/// in docs/generic-audit.md). Revision 5 added `evidence_digest` and
/// `provenance`, which a baseline comparison requires; revision 6 added
/// `rules[].limits_reached` and the phrase and placeholder modules;
/// revision 7 added near-duplicate passages and their matched spans;
/// revision 8 added the `inlines` index, link inventory, and formatting
/// composition.
pub const revision: u32 = 8;
pub const file_name = "findings.v1.json";
/// Per-list cap for the input diagnostics lists (counts stay exact).
pub const max_listed_inputs: usize = 1000;
/// Populations listed in the document (counts stay exact).
pub const max_listed_populations: usize = 50_000;
/// Divergences listed per population finding (counts stay exact).
pub const max_listed_divergences: usize = 500;

pub const EmitOptions = struct {
    content_root: []const u8,
    source_revision: ?[]const u8 = null,
    /// Host-independent reproduction command.
    invocation: []const u8,
};

const Json = @import("json_writer.zig").Writer;

fn digest(gpa: std.mem.Allocator, data: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "sha256:{s}", .{try util.sha256Hex(gpa, data)});
}

/// Identity of the audited inputs: every catalog entry's path, status, and
/// content hash, in path order.
fn corpusDigest(gpa: std.mem.Allocator, cat: *const catalog.Catalog) ![]const u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (cat.entries) |e| {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(e.bytes, &h, .{});
        hasher.update(e.path);
        hasher.update("\x00");
        hasher.update(@tagName(e.status));
        hasher.update("\x00");
        hasher.update(&h);
        hasher.update("\n");
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.fmt.allocPrint(gpa, "sha256:{x}", .{&out});
}

/// Hash of every catalog entry's path, status, malformed reason, record id,
/// and collection, plus the refused entries and truncation flags: which
/// sources exist and what identity they have, independent of their bytes.
pub fn catalogDigest(gpa: std.mem.Allocator, cat: *const catalog.Catalog) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.print(gpa, "{d}\n{}\n{}\n", .{ cat.discovered, cat.discovery_truncated, cat.corpus_truncated });
    for (cat.entries) |e| try buf.print(gpa, "{s}\x00{s}\x00{s}\x00{s}\x00{s}\n", .{ e.path, @tagName(e.status), if (e.malformed) |m| m.jsonName() else "", e.id orelse "\x00", e.collection });
    for (cat.skipped) |s| try buf.print(gpa, "skipped\x00{s}\x00{s}\n", .{ s.path, @tagName(s.kind) });
    return digest(gpa, buf.items);
}

/// Hash of every read entry's path and content SHA-256, in path order.
pub fn contentDigest(gpa: std.mem.Allocator, cat: *const catalog.Catalog) ![]const u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (cat.entries) |e| {
        if (e.status == .unreadable or e.status == .corpus_limit) continue;
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(e.bytes, &h, .{});
        hasher.update(e.path);
        hasher.update("\x00");
        hasher.update(&h);
        hasher.update("\n");
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.fmt.allocPrint(gpa, "sha256:{x}", .{&out});
}

/// Identity: the rule instance plus the subject. Source locations are
/// evidence, not identity, so a finding keeps its id when its text moves.
pub fn findingId(gpa: std.mem.Allocator, rule: *const rulepack.Rule, f: *const modules.Finding) ![]const u8 {
    return findingIdOf(gpa, rule.instance_digest, @tagName(f.subject_kind), f.subject);
}

pub fn findingIdOf(gpa: std.mem.Allocator, instance_digest: []const u8, subject_kind: []const u8, subject: []const u8) ![]const u8 {
    return digest(gpa, try std.mem.concat(gpa, u8, &.{ instance_digest, "\n", subject_kind, "\n", subject }));
}

fn appendEvidenceLocation(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, cat: *const catalog.Catalog, idx: *const indexes.Indexes, source: u32, block: u32) !void {
    const entry = &cat.entries[source];
    const insp = &idx.sources[source].inspection.?;
    try buf.appendSlice(gpa, "{\"block\":");
    try util.appendJsonString(buf, gpa, insp.blocks[block].kind.jsonName());
    try buf.appendSlice(gpa, ",\"collection\":");
    try util.appendJsonString(buf, gpa, entry.collection);
    try buf.appendSlice(gpa, ",\"path\":");
    try util.appendJsonString(buf, gpa, entry.path);
    try buf.appendSlice(gpa, ",\"record_id\":");
    if (entry.id) |id| try util.appendJsonString(buf, gpa, id) else try buf.appendSlice(gpa, "null");
    try buf.appendSlice(gpa, ",\"section\":[");
    for (try insp.sectionPath(gpa, insp.blocks[block].section), 0..) |title, i| {
        if (i > 0) try buf.append(gpa, ',');
        try util.appendJsonString(buf, gpa, title);
    }
    try buf.appendSlice(gpa, "]}");
}

/// The finding's evidence without byte, line, and column positions, as
/// canonical JSON: measurements, distribution, population status and
/// divergences, the exact occurrence count, and every listed occurrence's
/// path, record id, collection, block kind, section path, and memberships.
/// Equal digests mean the evidence is unchanged apart from where it sits in
/// its file, so line churn elsewhere in a source never reads as a change.
pub fn canonicalEvidence(gpa: std.mem.Allocator, cat: *const catalog.Catalog, idx: *const indexes.Indexes, f: *const modules.Finding) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(gpa, "{\"distribution\":[");
    for (f.by_collection, 0..) |c, i| {
        if (i > 0) try buf.append(gpa, ',');
        try buf.appendSlice(gpa, "{\"collection\":");
        try util.appendJsonString(&buf, gpa, c.collection);
        try buf.print(gpa, ",\"inspected_bytes\":{d},\"occurrences\":{d},\"records\":{d}}}", .{ c.inspected_bytes, c.occurrences, c.records });
    }
    const pop: ?*const populations.Population = if (f.population) |pi| &idx.populations.list[pi] else null;
    const divs = if (pop) |p| (if (p.comparison) |c| c.divergences else &.{}) else &.{};
    try buf.print(gpa, "],\"divergence_count\":{d},\"divergences\":[", .{divs.len});
    for (divs[0..@min(divs.len, max_listed_divergences)], 0..) |d, i| {
        if (i > 0) try buf.append(gpa, ',');
        try buf.appendSlice(gpa, "{\"embedded\":");
        if (d.embedded) |b| try appendEvidenceLocation(&buf, gpa, cat, idx, memberSource(pop.?, .embedded).?, b) else try buf.appendSlice(gpa, "null");
        try buf.print(gpa, ",\"kind\":\"{s}\",\"standalone\":", .{@tagName(d.kind)});
        if (d.standalone) |b| try appendEvidenceLocation(&buf, gpa, cat, idx, memberSource(pop.?, .standalone).?, b) else try buf.appendSlice(gpa, "null");
        try buf.append(gpa, '}');
    }
    try buf.append(gpa, ']');
    // Only near-duplicate findings have matches, so every other finding
    // keeps the digest it had before the key existed.
    if (f.matches.len > 0) {
        try buf.print(gpa, ",\"match_count\":{d},\"matches\":[", .{f.match_count});
        for (f.matches, 0..) |m, i| {
            if (i > 0) try buf.append(gpa, ',');
            try buf.print(gpa, "{{\"location\":", .{});
            try appendEvidenceLocation(&buf, gpa, cat, idx, m.span.source, m.span.block);
            try buf.print(gpa, ",\"side\":\"{s}\",\"words\":{d}}}", .{ sideName(m.side), m.words });
        }
        try buf.append(gpa, ']');
    }
    try buf.appendSlice(gpa, ",\"measurements\":[");
    for (f.measurements, 0..) |m, i| {
        if (i > 0) try buf.append(gpa, ',');
        try util.appendJsonString(&buf, gpa, m.name);
        try buf.print(gpa, ",{d}", .{m.value});
    }
    try buf.print(gpa, "],\"occurrence_count\":{d},\"occurrences\":[", .{f.occurrence_count});
    for (f.occurrences, 0..) |o, i| {
        if (i > 0) try buf.append(gpa, ',');
        try buf.appendSlice(gpa, "{\"location\":");
        try appendEvidenceLocation(&buf, gpa, cat, idx, o.source, o.block);
        try buf.appendSlice(gpa, ",\"memberships\":[");
        for (try idx.populations.membershipsOf(gpa, o.source, o.block), 0..) |ref, ri| {
            if (ri > 0) try buf.append(gpa, ',');
            try util.appendJsonString(&buf, gpa, idx.populations.list[ref.population].id);
            try buf.print(gpa, ",\"{s}\"", .{@tagName(ref.role)});
        }
        try buf.appendSlice(gpa, "]}");
    }
    try buf.appendSlice(gpa, "],\"population\":");
    if (pop) |p| {
        try buf.print(gpa, "[\"{s}\",\"{s}\",\"{s}\"]", .{ @tagName(p.status), if (p.reason) |r| @tagName(r) else "", if (p.comparison) |c| @tagName(c.copy) else "" });
    } else try buf.appendSlice(gpa, "null");
    try buf.append(gpa, '}');
    return buf.toOwnedSlice(gpa);
}

fn sideName(side: u1) []const u8 {
    return if (side == 0) "a" else "b";
}

fn exceptionKey(gpa: std.mem.Allocator, rule: usize, finding_id: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "{d}\n{s}", .{ rule, finding_id });
}

/// A finding's identity and its position-free evidence digest.
pub const Identity = struct { id: []const u8, evidence: []const u8 };

/// Identities per rule, per finding, in result order. Computed once and
/// shared by `findings.v1.json` and the baseline comparison.
pub fn identify(gpa: std.mem.Allocator, cat: *const catalog.Catalog, pack: *const rulepack.Pack, result: *const modules.Result) ![]const []const Identity {
    const out = try gpa.alloc([]const Identity, pack.rules.len);
    for (pack.rules, result.rules, out) |*rule, r, *rule_ids| {
        const list = try gpa.alloc(Identity, r.findings.len);
        for (r.findings, list) |*f, *ident| ident.* = .{
            .id = try findingId(gpa, rule, f),
            .evidence = try digest(gpa, try canonicalEvidence(gpa, cat, &result.indexes, f)),
        };
        rule_ids.* = list;
    }
    return out;
}

pub fn emit(gpa: std.mem.Allocator, buffer_allocator: std.mem.Allocator, cat: *const catalog.Catalog, pack: *const rulepack.Pack, result: *const modules.Result, ids: []const []const Identity, opts: EmitOptions) ![]u8 {
    var j: Json = .{ .gpa = buffer_allocator };
    errdefer j.buf.deinit(buffer_allocator);
    try j.open('{');
    try j.field("format", format_id);
    try j.field("schema_version", schema_version);
    try j.key("tool");
    try j.openCompact('{');
    try j.field("release_id", util.release_id);
    try j.field("version", util.audit_tool_version);
    try j.close('}');
    try j.field("invocation", opts.invocation);
    try j.key("source");
    try j.open('{');
    try j.field("content_root", opts.content_root);
    try j.field("page_family", "markdown");
    try j.field("revision", opts.source_revision);
    try j.close('}');
    try j.key("rule_pack");
    try j.open('{');
    try j.field("pack_id", pack.pack_id);
    try j.field("pack_version", pack.pack_version);
    try j.field("schema_version", pack.schema_version);
    try j.field("digest", pack.digest);
    try j.close('}');

    try emitInputs(gpa, &j, cat, &result.indexes);

    try j.key("indexes");
    try j.openCompact('[');
    for (indexes.build_order) |kind| {
        if (result.indexes.plan.contains(kind)) try j.str(@tagName(kind));
    }
    try j.close(']');

    try j.key("bounds");
    try j.open('{');
    try j.field("max_discovered_files", @as(u64, @import("audit.zig").max_discovered_files));
    try j.field("max_source_bytes", @as(u64, @import("frontmatter.zig").max_source_bytes));
    try j.field("max_corpus_bytes", @as(u64, catalog.max_corpus_bytes));
    try j.field("max_blocks_per_source", @as(u64, inspect.max_blocks_per_source));
    try j.field("max_sections_per_source", @as(u64, inspect.max_sections_per_source));
    try j.field("max_sentence_bytes", @as(u64, indexes.max_sentence_bytes));
    try j.field("max_occurrences_per_finding", @as(u64, modules.max_occurrences_per_finding));
    try j.field("max_findings_per_rule", @as(u64, modules.max_findings_per_rule));
    try j.field("max_listed_inputs", @as(u64, max_listed_inputs));
    try j.field("max_listed_populations", @as(u64, max_listed_populations));
    try j.field("max_listed_divergences", @as(u64, max_listed_divergences));
    try j.field("max_alignment_cells", populations.max_alignment_cells);
    try j.field("max_words_per_source", @as(u64, indexes.max_words_per_source));
    try j.field("max_distinct_phrases", @as(u64, modules.max_distinct_phrases));
    try j.field("max_phrase_bytes", @as(u64, modules.max_phrase_bytes));
    try j.field("max_placeholder_bytes", @as(u64, modules.max_placeholder_bytes));
    try j.field("max_passage_words", @as(u64, rulepack.max_passage_words));
    try j.field("near_sketch_size", @as(u64, modules.near_sketch_size));
    try j.field("max_bucket_texts", @as(u64, modules.max_bucket_texts));
    try j.field("max_candidate_pairs", @as(u64, modules.max_candidate_pairs));
    try j.field("max_compared_pairs", @as(u64, modules.max_compared_pairs));
    try j.field("max_listed_matches", @as(u64, modules.max_listed_matches));
    try j.close('}');

    // Reviewed exceptions, matched by (rule, finding id). The finding stays
    // in the document with its measurements; the exception is annotation.
    var exception_of: std.StringHashMapUnmanaged(usize) = .empty;
    for (pack.exceptions, 0..) |ex, i| try exception_of.put(gpa, try exceptionKey(gpa, ex.rule, ex.finding_id), i);
    const matched = try gpa.alloc(bool, pack.exceptions.len);
    @memset(matched, false);
    var excepted: u64 = 0;
    for (ids, 0..) |rule_ids, ri| {
        for (rule_ids) |ident| {
            if (exception_of.get(try exceptionKey(gpa, ri, ident.id))) |ei| {
                matched[ei] = true;
                excepted += 1;
            }
        }
    }

    var total: u64 = 0;
    var blocking: u64 = 0;
    var truncated_rules: u64 = 0;
    try j.key("rules");
    try j.open('[');
    for (pack.rules, result.rules) |*rule, r| {
        total += r.findings.len;
        if (rule.blocking) blocking += r.findings.len;
        if (r.candidates > r.findings.len) truncated_rules += 1;
        try j.open('{');
        try j.field("id", rule.id);
        try j.field("module", rule.module().name());
        try j.field("module_version", rule.module().version());
        try j.field("instance_digest", rule.instance_digest);
        try j.field("severity", @tagName(rule.severity));
        try j.field("blocking_intent", rule.blocking);
        try j.field("finding_count", @as(u64, r.findings.len));
        try j.field("candidate_count", r.candidates);
        try j.field("findings_truncated", r.candidates > r.findings.len);
        try j.field("excluded_sources", r.excluded_sources);
        try j.key("stale_exclusions");
        try j.openCompact('[');
        for (r.stale_exclusions) |x| try j.str(x);
        try j.close(']');
        try j.key("limits_reached");
        try j.openCompact('[');
        for (try limitsReached(gpa, r)) |l| {
            try j.openCompact('{');
            try j.field("bound", l.bound);
            try j.field("count", l.count);
            try j.close('}');
        }
        try j.close(']');
        try j.close('}');
    }
    try j.close(']');

    try j.key("summary");
    try j.open('{');
    try j.field("findings", total);
    try j.field("blocking_intent_findings", blocking);
    try j.field("truncated_rules", truncated_rules);
    try j.field("excepted_findings", excepted);
    try j.field("unmatched_exceptions", @as(u64, std.mem.count(bool, matched, &.{false})));
    try j.close('}');

    try j.key("findings");
    try j.open('[');
    for (pack.rules, result.rules, ids, 0..) |*rule, r, rule_ids, ri| {
        for (r.findings, rule_ids) |*f, ident| {
            const ex: ?*const rulepack.Exception = if (exception_of.get(try exceptionKey(gpa, ri, ident.id))) |ei| &pack.exceptions[ei] else null;
            try emitFinding(gpa, &j, cat, &result.indexes, rule, f, ident, ex);
        }
    }
    try j.close(']');

    try j.key("exceptions");
    try j.open('[');
    for (pack.exceptions, matched) |ex, hit| {
        try j.openCompact('{');
        try j.field("id", ex.id);
        try j.field("rule_id", pack.rules[ex.rule].id);
        try j.field("finding_id", ex.finding_id);
        try j.field("matched", hit);
        try j.close('}');
    }
    try j.close(']');
    try emitPopulations(gpa, &j, cat, &result.indexes, pack);
    try emitProvenance(gpa, &j, cat, pack);
    try j.close('}');
    try j.buf.append(buffer_allocator, '\n');
    return j.buf.toOwnedSlice(buffer_allocator);
}

/// Every bound that removed evidence from a rule's result: findings past
/// the per-rule cap, findings whose occurrence list was cut, then the
/// module's own bounds. Bounds that removed nothing are omitted.
pub fn limitsReached(gpa: std.mem.Allocator, r: modules.RuleResult) ![]const modules.Limit {
    var out: std.ArrayList(modules.Limit) = .empty;
    if (r.candidates > r.findings.len) try out.append(gpa, .{ .bound = "max_findings_per_rule", .count = r.candidates - r.findings.len });
    var cut: u64 = 0;
    for (r.findings) |f| cut += @intFromBool(f.occurrence_count > f.occurrences.len);
    if (cut > 0) try out.append(gpa, .{ .bound = "max_occurrences_per_finding", .count = cut });
    try out.appendSlice(gpa, r.limits);
    return out.items;
}

fn emitInputs(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes) !void {
    var inspected: u64 = 0;
    var not_inspected: u64 = 0;
    var with_issues: u64 = 0;
    for (cat.entries, idx.sources) |e, s| {
        if (e.status == .inspectable) inspected += 1 else not_inspected += 1;
        if (s.inspection) |insp| {
            if (insp.issues.count() > 0) with_issues += 1;
        }
    }
    try j.key("inputs");
    try j.open('{');
    try j.field("discovered", @as(u64, cat.discovered));
    try j.field("audited", @as(u64, cat.entries.len));
    try j.field("inspected", inspected);
    try j.field("discovery_truncated", cat.discovery_truncated);
    try j.field("corpus_truncated", cat.corpus_truncated);
    try j.field("corpus_digest", try corpusDigest(gpa, cat));

    try j.field("not_inspected_count", not_inspected);
    try j.key("not_inspected");
    try j.open('[');
    var listed: usize = 0;
    for (cat.entries) |e| {
        if (e.status == .inspectable) continue;
        if (listed == max_listed_inputs) break;
        listed += 1;
        try j.openCompact('{');
        try j.field("path", e.path);
        try j.field("status", @tagName(e.status));
        try j.field("reason", if (e.malformed) |m| m.jsonName() else null);
        try j.close('}');
    }
    try j.close(']');

    try j.field("skipped_entry_count", @as(u64, cat.skipped.len));
    try j.key("skipped_entries");
    try j.open('[');
    for (cat.skipped[0..@min(cat.skipped.len, max_listed_inputs)]) |s| {
        try j.openCompact('{');
        try j.field("path", s.path);
        try j.field("kind", @tagName(s.kind));
        try j.close('}');
    }
    try j.close(']');

    try j.field("inspection_issue_count", with_issues);
    try j.key("inspection_issues");
    try j.open('[');
    listed = 0;
    for (cat.entries, idx.sources) |e, s| {
        const insp = s.inspection orelse continue;
        if (insp.issues.count() == 0) continue;
        if (listed == max_listed_inputs) break;
        listed += 1;
        try j.openCompact('{');
        try j.field("path", e.path);
        try j.key("issues");
        try j.open('[');
        for (std.meta.tags(inspect.Issue)) |issue| {
            if (insp.issues.contains(issue)) try j.str(@tagName(issue));
        }
        try j.close(']');
        try j.close('}');
    }
    try j.close(']');
    try j.close('}');
}

fn emitFinding(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes, rule: *const rulepack.Rule, f: *const modules.Finding, ident: Identity, exception: ?*const rulepack.Exception) !void {
    try j.open('{');
    try j.field("finding_id", ident.id);
    try j.field("rule_id", rule.id);
    try j.field("module", rule.module().name());
    try j.field("module_version", rule.module().version());
    try j.field("rule_instance_digest", rule.instance_digest);
    try j.field("severity", @tagName(rule.severity));
    try j.field("blocking_intent", rule.blocking);
    try j.key("subject");
    try j.openCompact('{');
    try j.field("kind", @tagName(f.subject_kind));
    try j.field("text", f.subject);
    try j.close('}');
    try j.key("measurements");
    try j.openCompact('{');
    for (f.measurements) |m| try j.field(m.name, m.value);
    try j.close('}');
    if (f.by_collection.len > 0) {
        try j.key("distribution");
        try j.open('[');
        for (f.by_collection) |c| {
            try j.openCompact('{');
            try j.field("collection", c.collection);
            try j.field("occurrences", c.occurrences);
            try j.field("records", c.records);
            try j.field("inspected_bytes", c.inspected_bytes);
            try j.field("per_million_bytes", if (c.inspected_bytes == 0) 0 else c.occurrences * 1_000_000 / c.inspected_bytes);
            try j.close('}');
        }
        try j.close(']');
    }
    if (f.population) |pi| try emitComparison(gpa, j, cat, idx, &idx.populations.list[pi]);
    if (f.subject_kind == .passage_pair) {
        try j.field("match_count", f.match_count);
        try j.field("matches_listed", @as(u64, f.matches.len));
        try j.key("matches");
        try j.open('[');
        for (f.matches) |m| {
            try j.openCompact('{');
            try j.field("side", sideName(m.side));
            try j.field("words", @as(u64, m.words));
            try emitLocation(gpa, j, cat, idx, m.span);
            try j.close('}');
        }
        try j.close(']');
    }
    try j.field("occurrence_count", f.occurrence_count);
    try j.field("occurrences_listed", @as(u64, f.occurrences.len));
    try j.key("occurrences");
    try j.open('[');
    for (f.occurrences) |o| {
        try j.openCompact('{');
        try emitLocation(gpa, j, cat, idx, o);
        try j.key("memberships");
        try j.open('[');
        for (try idx.populations.membershipsOf(gpa, o.source, o.block)) |ref| {
            try j.open('{');
            try j.field("population_id", idx.populations.list[ref.population].id);
            try j.field("role", @tagName(ref.role));
            try j.close('}');
        }
        try j.close(']');
        try j.close('}');
    }
    try j.close(']');
    try j.key("exception");
    if (exception) |ex| {
        try j.openCompact('{');
        try j.field("id", ex.id);
        try j.field("reason", ex.reason);
        try j.close('}');
    } else try j.optStr(null);
    try j.field("evidence_digest", ident.evidence);
    try j.close('}');
}

/// Deterministic provenance: what was read (catalog, content), which rule
/// pack measured it, and which engine semantics produced the document.
fn emitProvenance(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, pack: *const rulepack.Pack) !void {
    try j.key("provenance");
    try j.open('{');
    try j.field("catalog_digest", try catalogDigest(gpa, cat));
    try j.field("content_digest", try contentDigest(gpa, cat));
    try j.field("rule_pack_digest", pack.digest);
    try j.key("engine");
    try j.open('{');
    try j.field("release_id", util.release_id);
    try j.field("findings_revision", revision);
    try j.field("inspection_semantics", inspect.semantics_version);
    try j.key("modules");
    try j.open('[');
    for (std.meta.tags(rulepack.ModuleId)) |m| {
        try j.openCompact('{');
        try j.field("module", m.name());
        try j.field("version", m.version());
        try j.close('}');
    }
    try j.close(']');
    try j.close('}');
    try j.close('}');
}

/// The location fields every occurrence and divergence side shares.
fn emitLocation(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes, o: modules.Occurrence) !void {
    const entry = &cat.entries[o.source];
    const insp = &idx.sources[o.source].inspection.?;
    const blk = insp.blocks[o.block];
    try j.field("path", entry.path);
    try j.field("record_id", entry.id);
    try j.field("collection", entry.collection);
    try j.field("block", blk.kind.jsonName());
    try j.key("section");
    try j.open('[');
    for (try insp.sectionPath(gpa, blk.section)) |title| try j.str(title);
    try j.close(']');
    try j.field("byte_start", o.start);
    try j.field("byte_end", o.end);
    try j.field("line_start", o.line_start);
    try j.field("line_end", o.line_end);
    try j.field("column", o.column);
}

fn blockOccurrence(cat: *const catalog.Catalog, idx: *const indexes.Indexes, source: u32, block: u32) modules.Occurrence {
    const span = idx.sources[source].inspection.?.blocks[block].span;
    const bytes = cat.entries[source].bytes;
    const line_start = if (std.mem.lastIndexOfScalar(u8, bytes[0..span.start], '\n')) |nl| nl + 1 else 0;
    return .{ .source = source, .block = block, .start = span.start, .end = span.end, .line_start = span.line_start, .line_end = span.line_end, .column = @intCast(span.start - line_start + 1) };
}

fn memberSource(pop: *const populations.Population, role: populations.Role) ?u32 {
    for (pop.members) |m| {
        if (m.role == role) return m.source;
    }
    return null;
}

fn emitSide(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes, k: []const u8, source: ?u32, block: ?u32) !void {
    try j.key(k);
    if (block) |b| {
        try j.openCompact('{');
        try emitLocation(gpa, j, cat, idx, blockOccurrence(cat, idx, source.?, b));
        try j.close('}');
    } else try j.optStr(null);
}

fn emitStatus(j: *Json, pop: *const populations.Population) !void {
    try j.field("population_id", pop.id);
    try j.field("status", @tagName(pop.status));
    try j.field("reason", if (pop.reason) |r| @tagName(r) else null);
    try j.field("copy", if (pop.comparison) |c| @tagName(c.copy) else null);
}

/// Population findings: the association status, then every non-exact
/// block with its location in the standalone record and in the host.
fn emitComparison(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes, pop: *const populations.Population) !void {
    try j.key("population");
    try j.openCompact('{');
    try emitStatus(j, pop);
    try j.close('}');
    const divs = if (pop.comparison) |c| c.divergences else &.{};
    try j.field("divergence_count", @as(u64, divs.len));
    try j.field("divergences_listed", @as(u64, @min(divs.len, max_listed_divergences)));
    try j.key("divergences");
    try j.open('[');
    const standalone = memberSource(pop, .standalone);
    const host = memberSource(pop, .embedded);
    for (divs[0..@min(divs.len, max_listed_divergences)]) |d| {
        try j.open('{');
        try j.field("kind", @tagName(d.kind));
        try emitSide(gpa, j, cat, idx, "standalone", standalone, d.standalone);
        try emitSide(gpa, j, cat, idx, "embedded", host, d.embedded);
        try j.close('}');
    }
    try j.close(']');
}

/// The logical population map: per-declaration totals, then every
/// population with its evidence, members, and copy measurements.
fn emitPopulations(gpa: std.mem.Allocator, j: *Json, cat: *const catalog.Catalog, idx: *const indexes.Indexes, pack: *const rulepack.Pack) !void {
    const pops = &idx.populations;
    try j.key("populations");
    try j.open('{');
    try j.key("declarations");
    try j.open('[');
    for (pack.populations, 0..) |decl, di| {
        const sum = if (pops.summaries.len > 0) pops.summaries[di] else populations.Summary{};
        try j.open('{');
        try j.field("id", decl.id);
        try j.field("standalone_records", sum.standalone_records);
        try j.field("populations", sum.populations);
        try j.field("resolved", sum.resolved);
        try j.field("ambiguous", sum.ambiguous);
        try j.field("unresolved", sum.unresolved);
        try j.key("copies");
        try j.openCompact('{');
        for (std.meta.tags(populations.Copy)) |c| try j.field(@tagName(c), sum.copies.get(c));
        try j.close('}');
        try j.field("stale_mapping_count", @as(u64, sum.stale_mappings.len));
        try j.key("stale_mappings");
        try j.openCompact('[');
        for (sum.stale_mappings[0..@min(sum.stale_mappings.len, max_listed_inputs)]) |m| try j.str(m);
        try j.close(']');
        try j.close('}');
    }
    try j.close(']');
    try j.field("population_count", @as(u64, pops.list.len));
    try j.field("populations_listed", @as(u64, @min(pops.list.len, max_listed_populations)));
    try j.key("list");
    try j.open('[');
    for (pops.list[0..@min(pops.list.len, max_listed_populations)]) |*pop| {
        try j.open('{');
        try emitStatus(j, pop);
        try j.field("declaration", pack.populations[pop.declaration].id);
        try j.field("standalone_id", pop.standalone_id);
        if (pop.comparison) |c| {
            try j.key("measurements");
            try j.openCompact('{');
            try j.field("standalone_blocks", c.standalone_blocks);
            try j.field("exact", c.exact);
            try j.field("formatting_differs", c.formatting_differs);
            try j.field("text_differs", c.text_differs);
            try j.field("missing_from_embedded", c.missing_from_embedded);
            try j.field("extra_in_embedded", c.extra_in_embedded);
            try j.close('}');
        } else {
            try j.key("measurements");
            try j.optStr(null);
        }
        try j.key("evidence");
        try j.open('[');
        for (pop.evidence) |e| {
            try j.openCompact('{');
            try j.field("kind", @tagName(e.kind));
            try j.field("host_id", e.host_id);
            try j.field("declared_by", if (e.declared_by) |d| cat.entries[d].path else null);
            try j.field("relation", e.relation);
            try j.close('}');
        }
        try j.close(']');
        try j.key("members");
        try j.open('[');
        for (pop.members) |m| {
            const entry = &cat.entries[m.source];
            try j.openCompact('{');
            try j.field("role", @tagName(m.role));
            try j.field("path", entry.path);
            try j.field("record_id", entry.id);
            try j.field("collection", entry.collection);
            try j.field("blocks", @as(u64, m.blocks.len));
            if (m.blocks.len > 0) {
                const insp = &idx.sources[m.source].inspection.?;
                const first = insp.blocks[m.blocks[0]].span;
                const last = insp.blocks[m.blocks[m.blocks.len - 1]].span;
                try j.key("section");
                try j.open('[');
                for (try insp.sectionPath(gpa, insp.blocks[m.blocks[0]].section)) |title| try j.str(title);
                try j.close(']');
                try j.field("byte_start", first.start);
                try j.field("byte_end", last.end);
                try j.field("line_start", first.line_start);
                try j.field("line_end", last.line_end);
            }
            try j.close('}');
        }
        try j.close(']');
        try j.close('}');
    }
    try j.close(']');
    try j.close('}');
}
