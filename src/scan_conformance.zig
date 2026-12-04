//! `scan-conformance.v1.json`: an optional comparison of the source catalog
//! with Boris's canonical source model (`boris scan`, schema
//! `boris-source-model/1.0.0`). The contract is docs/scan-conformance.md.
//!
//! The adapter reads a scan document that the caller produced. It never runs
//! Boris, and nothing else in the audit depends on it: the tool runs
//! completely without Boris installed. Boris is the oracle for identity and
//! frontmatter acceptance; every disagreement is reported precisely, with
//! the Boris diagnostics for that source, and never silently reconciled.

const std = @import("std");
const util = @import("util.zig");
const catalog = @import("catalog.zig");
const baseline = @import("baseline.zig");
const Json = @import("json_writer.zig").Writer;

pub const format_id = "boris-content-audit-scan-conformance";
pub const schema_version: u32 = 1;
pub const file_name = "scan-conformance.v1.json";
pub const scan_format = "boris-source-model";
pub const scan_schema_version = "1.0.0";
pub const max_scan_bytes: usize = util.max_previous_report_bytes;
/// Differences listed in the document (counts stay exact).
pub const max_listed_differences: usize = 10_000;

pub const Check = enum {
    /// The source is in one inventory and not the other.
    presence,
    /// The record id (explicit `id`, else path-derived).
    identity,
    /// Whether the frontmatter was accepted.
    frontmatter_acceptance,
    /// The declared `parent`.
    parent,
    /// The declared `relations`, as a set of kind and target.
    relations,
};

pub const Diagnostic = struct { code: []const u8, severity: []const u8, line: ?i64 };

pub const Page = struct {
    path: []const u8,
    id: []const u8,
    complete: bool,
    parent: ?[]const u8,
    /// `kind target` lines, sorted.
    relations: []const []const u8,
    diagnostics: []const Diagnostic = &.{},
};

pub const Scan = struct {
    boris_version: []const u8,
    compiler: []const u8,
    vcs_revision: []const u8,
    ok: bool,
    graph_frozen: bool,
    error_count: i64,
    /// Sorted by path.
    pages: []const Page,
    /// Diagnostics without a source path.
    global_diagnostics: []const Diagnostic,
    /// Every diagnostic code with its count, sorted by code.
    codes: []const CodeCount,
};

pub const CodeCount = struct { code: []const u8, count: u64 };

fn lessPage(_: void, a: Page, b: Page) bool {
    return std.mem.order(u8, a.path, b.path) == .lt;
}

fn findPage(pages: []const Page, path: []const u8) ?usize {
    return std.sort.binarySearch(Page, pages, path, struct {
        fn order(key: []const u8, p: Page) std.math.Order {
            return std.mem.order(u8, key, p.path);
        }
    }.order);
}

fn relationLines(gpa: std.mem.Allocator, kinds_targets: anytype) ![]const []const u8 {
    const out = try gpa.alloc([]const u8, kinds_targets.len);
    for (kinds_targets, out) |rel, *line| line.* = try std.fmt.allocPrint(gpa, "{s} {s}", .{ rel.kind, rel.target });
    util.sortStrings(gpa, out);
    return out;
}

/// Parse a `boris scan` document over the same content root label.
pub fn parse(gpa: std.mem.Allocator, bytes: []const u8, content_root: []const u8, diag: *baseline.Diagnostic) baseline.Error!Scan {
    const r: baseline.Reader = .{ .gpa = gpa, .diag = diag };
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
    if (!util.eql(fmt, scan_format)) return r.fail("$.format", .unsupported_format, "expected \"{s}\", found \"{s}\"", .{ scan_format, fmt });
    const sv = try r.string(root, "$", "schemaVersion");
    if (!util.eql(sv, scan_schema_version)) return r.fail("$.schemaVersion", .unsupported_schema_version, "expected \"{s}\", found \"{s}\"", .{ scan_schema_version, sv });
    const label = try r.string(root, "$", "contentRoot");
    if (!util.eql(label, content_root)) return r.fail("$.contentRoot", .contract_mismatch, "scan \"{s}\", audit \"{s}\" (run boris scan --input with the audit's --content-root)", .{ label, content_root });
    const family = try r.string(root, "$", "inputFormat");
    if (!util.eql(family, "markdown")) return r.fail("$.inputFormat", .contract_mismatch, "scan \"{s}\", audit \"markdown\"", .{family});

    const page_items = try r.array(root, "$", "pages");
    const pages = try gpa.alloc(Page, page_items.len);
    for (page_items, pages, 0..) |item, *page, i| {
        const path = try std.fmt.allocPrint(gpa, "$.pages[{d}]", .{i});
        const o = try r.object(item, path);
        const fm = try r.objectAt(o, path, "frontmatter");
        const rel_items = try r.array(o, path, "relations");
        const rels = try gpa.alloc(struct { kind: []const u8, target: []const u8 }, rel_items.len);
        for (rel_items, rels, 0..) |rv, *rel, ri| {
            const rp = try std.fmt.allocPrint(gpa, "{s}.relations[{d}]", .{ path, ri });
            const ro = try r.object(rv, rp);
            rel.* = .{ .kind = try r.string(ro, rp, "kind"), .target = try r.string(ro, rp, "target") };
        }
        page.* = .{
            .path = try r.string(o, path, "sourcePath"),
            .id = try r.string(o, path, "id"),
            .complete = try r.boolean(fm, try r.at(path, "frontmatter"), "complete"),
            .parent = try r.optString(o, path, "parent"),
            .relations = try relationLines(gpa, rels),
        };
    }
    std.mem.sort(Page, pages, {}, lessPage);
    if (pages.len > 1) for (pages[1..], 0..) |p, i| {
        if (util.eql(p.path, pages[i].path)) return r.fail("$.pages", .duplicate_entry, "sourcePath \"{s}\" is listed twice", .{p.path});
    };

    var per_page: std.StringHashMapUnmanaged(std.ArrayList(Diagnostic)) = .empty;
    var global: std.ArrayList(Diagnostic) = .empty;
    var codes: std.StringArrayHashMapUnmanaged(u64) = .empty;
    for (try r.array(root, "$", "diagnostics"), 0..) |item, i| {
        const path = try std.fmt.allocPrint(gpa, "$.diagnostics[{d}]", .{i});
        const o = try r.object(item, path);
        const line = try r.get(o, path, "line");
        const d: Diagnostic = .{ .code = try r.string(o, path, "code"), .severity = try r.string(o, path, "severity"), .line = if (line == .integer) line.integer else null };
        (try codes.getOrPutValue(gpa, d.code, 0)).value_ptr.* += 1;
        if (try r.optString(o, path, "sourcePath")) |sp| {
            const gop = try per_page.getOrPut(gpa, sp);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(gpa, d);
        } else try global.append(gpa, d);
    }
    for (pages) |*p| if (per_page.get(p.path)) |list| {
        p.diagnostics = list.items;
    };
    const code_list = try gpa.alloc(CodeCount, codes.count());
    for (codes.keys(), codes.values(), code_list) |k, v, *c| c.* = .{ .code = k, .count = v };
    std.mem.sort(CodeCount, code_list, {}, struct {
        fn less(_: void, a: CodeCount, b: CodeCount) bool {
            return std.mem.order(u8, a.code, b.code) == .lt;
        }
    }.less);

    return .{
        .boris_version = try r.string(root, "$", "borisVersion"),
        .compiler = try r.string(root, "$", "compiler"),
        .vcs_revision = try r.string(root, "$", "vcsRevision"),
        .ok = try r.boolean(root, "$", "ok"),
        .graph_frozen = try r.boolean(root, "$", "graphFrozen"),
        .error_count = try r.integer(root, "$", "errorCount"),
        .pages = pages,
        .global_diagnostics = global.items,
        .codes = code_list,
    };
}

pub const Difference = struct {
    check: Check,
    path: []const u8,
    auditor: ?[]const u8,
    scan: ?[]const u8,
    /// The scan diagnostics for this source; empty when the scan has no page.
    diagnostics: []const Diagnostic,
};

pub const Tally = struct { agree: u64 = 0, differ: u64 = 0, not_compared: u64 = 0 };

pub const Result = struct {
    tallies: std.EnumArray(Check, Tally),
    differences: []const Difference,
};

fn boolText(b: bool) []const u8 {
    return if (b) "accepted" else "rejected";
}

/// Compare every catalog entry and scan page, joined by content-root path.
pub fn compare(gpa: std.mem.Allocator, cat: *const catalog.Catalog, scan: *const Scan) !Result {
    var tallies: std.EnumArray(Check, Tally) = .initFill(.{});
    var diffs: std.ArrayList(Difference) = .empty;
    const seen = try gpa.alloc(bool, scan.pages.len);
    @memset(seen, false);
    const T = struct {
        fn record(t: *std.EnumArray(Check, Tally), list: *std.ArrayList(Difference), a: std.mem.Allocator, d: Difference, equal: bool) !void {
            if (equal) {
                t.getPtr(d.check).agree += 1;
            } else {
                t.getPtr(d.check).differ += 1;
                try list.append(a, d);
            }
        }
    };
    for (cat.entries) |*e| {
        const pi = findPage(scan.pages, e.path) orelse {
            try T.record(&tallies, &diffs, gpa, .{ .check = .presence, .path = e.path, .auditor = @tagName(e.status), .scan = null, .diagnostics = &.{} }, false);
            continue;
        };
        seen[pi] = true;
        tallies.getPtr(.presence).agree += 1;
        const page = &scan.pages[pi];
        const base: Difference = .{ .check = .identity, .path = e.path, .auditor = null, .scan = null, .diagnostics = page.diagnostics };
        if (e.status == .unreadable or e.status == .corpus_limit) {
            inline for (.{ .identity, .frontmatter_acceptance, .parent, .relations }) |c| tallies.getPtr(c).not_compared += 1;
            continue;
        }
        if (e.id) |id| {
            var d = base;
            d.auditor = id;
            d.scan = page.id;
            try T.record(&tallies, &diffs, gpa, d, util.eql(id, page.id));
        } else tallies.getPtr(.identity).not_compared += 1;

        const accepted = e.status == .inspectable;
        var acc = base;
        acc.check = .frontmatter_acceptance;
        acc.auditor = boolText(accepted);
        acc.scan = boolText(page.complete);
        try T.record(&tallies, &diffs, gpa, acc, accepted == page.complete);
        if (!accepted or !page.complete) {
            tallies.getPtr(.parent).not_compared += 1;
            tallies.getPtr(.relations).not_compared += 1;
            continue;
        }

        var parent = base;
        parent.check = .parent;
        parent.auditor = e.parent;
        parent.scan = page.parent;
        try T.record(&tallies, &diffs, gpa, parent, if (e.parent) |x| (if (page.parent) |y| util.eql(x, y) else false) else page.parent == null);

        const mine = try relationLines(gpa, e.relations);
        var rel = base;
        rel.check = .relations;
        rel.auditor = try std.mem.join(gpa, "\n", mine);
        rel.scan = try std.mem.join(gpa, "\n", page.relations);
        try T.record(&tallies, &diffs, gpa, rel, util.eql(rel.auditor.?, rel.scan.?));
    }
    for (scan.pages, seen) |p, hit| {
        if (hit) continue;
        try T.record(&tallies, &diffs, gpa, .{ .check = .presence, .path = p.path, .auditor = null, .scan = "page", .diagnostics = p.diagnostics }, false);
    }
    std.mem.sort(Difference, diffs.items, {}, struct {
        fn less(_: void, a: Difference, b: Difference) bool {
            return switch (std.mem.order(u8, a.path, b.path)) {
                .lt => true,
                .gt => false,
                .eq => @backingInt(a.check) < @backingInt(b.check),
            };
        }
    }.less);
    return .{ .tallies = tallies, .differences = diffs.items };
}

fn emitDiagnostics(j: *Json, list: []const Diagnostic) !void {
    try j.open('[');
    for (list) |d| {
        try j.openCompact('{');
        try j.field("code", d.code);
        try j.field("severity", d.severity);
        try j.key("line");
        if (d.line) |l| try j.num(@intCast(l)) else try j.optStr(null);
        try j.close('}');
    }
    try j.close(']');
}

pub fn emit(gpa: std.mem.Allocator, cat: *const catalog.Catalog, scan: *const Scan, result: *const Result) ![]u8 {
    var j: Json = .{ .gpa = gpa };
    try j.open('{');
    try j.field("format", format_id);
    try j.field("schema_version", schema_version);
    try j.key("tool");
    try j.openCompact('{');
    try j.field("release_id", util.release_id);
    try j.field("version", util.audit_tool_version);
    try j.close('}');
    try j.key("scan");
    try j.open('{');
    try j.field("format", scan_format);
    try j.field("schema_version", scan_schema_version);
    try j.field("boris_version", scan.boris_version);
    try j.field("compiler", scan.compiler);
    try j.field("vcs_revision", scan.vcs_revision);
    try j.field("ok", scan.ok);
    try j.field("graph_frozen", scan.graph_frozen);
    try j.field("page_count", @as(u64, scan.pages.len));
    try j.field("error_count", @as(u64, @intCast(@max(0, scan.error_count))));
    try j.close('}');
    try j.key("summary");
    try j.open('{');
    try j.field("catalog_entries", @as(u64, cat.entries.len));
    try j.field("scan_pages", @as(u64, scan.pages.len));
    try j.field("differences", @as(u64, result.differences.len));
    try j.field("conforms", result.differences.len == 0);
    try j.key("checks");
    try j.open('{');
    for (std.meta.tags(Check)) |c| {
        const t = result.tallies.get(c);
        try j.key(@tagName(c));
        try j.openCompact('{');
        try j.field("agree", t.agree);
        try j.field("differ", t.differ);
        try j.field("not_compared", t.not_compared);
        try j.close('}');
    }
    try j.close('}');
    try j.close('}');
    try j.field("differences_listed", @as(u64, @min(result.differences.len, max_listed_differences)));
    try j.key("differences");
    try j.open('[');
    for (result.differences[0..@min(result.differences.len, max_listed_differences)]) |d| {
        try j.openCompact('{');
        try j.field("check", @tagName(d.check));
        try j.field("path", d.path);
        try j.field("auditor", d.auditor);
        try j.field("scan", d.scan);
        try j.key("scan_diagnostics");
        try emitDiagnostics(&j, d.diagnostics);
        try j.close('}');
    }
    try j.close(']');
    try j.key("diagnostics");
    try j.open('{');
    try j.key("codes");
    try j.open('[');
    for (scan.codes) |c| {
        try j.openCompact('{');
        try j.field("code", c.code);
        try j.field("count", c.count);
        try j.close('}');
    }
    try j.close(']');
    try j.key("without_source");
    try emitDiagnostics(&j, scan.global_diagnostics);
    try j.close('}');
    try j.close('}');
    try j.buf.append(gpa, '\n');
    return j.buf.toOwnedSlice(gpa);
}

test "scan documents are refused unless they describe the same tree" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { json: []const u8, path: []const u8, code: baseline.Code };
    for ([_]Case{
        .{ .json = "{", .path = "$", .code = .invalid_json },
        .{ .json = "{\"format\":\"boris-content-audit-findings\"}", .path = "$.format", .code = .unsupported_format },
        .{ .json = "{\"format\":\"boris-source-model\",\"schemaVersion\":\"2.0.0\"}", .path = "$.schemaVersion", .code = .unsupported_schema_version },
        .{ .json = "{\"format\":\"boris-source-model\",\"schemaVersion\":\"1.0.0\",\"contentRoot\":\"site\"}", .path = "$.contentRoot", .code = .contract_mismatch },
        .{ .json = "{\"format\":\"boris-source-model\",\"schemaVersion\":\"1.0.0\",\"contentRoot\":\"content\",\"inputFormat\":\"cook\"}", .path = "$.inputFormat", .code = .contract_mismatch },
        .{ .json = "{\"format\":\"boris-source-model\",\"schemaVersion\":\"1.0.0\",\"contentRoot\":\"content\",\"inputFormat\":\"markdown\"}", .path = "$.pages", .code = .missing_key },
    }) |c| {
        var diag: baseline.Diagnostic = .{};
        try std.testing.expectError(error.IncompatibleInput, parse(a, c.json, "content", &diag));
        try std.testing.expectEqualStrings(c.path, diag.path);
        try std.testing.expectEqual(c.code, diag.code);
    }
}
