//! Compatibility baselines: the observable contract later refactors must not
//! change by accident. See docs/compatibility-baselines.md.
//!
//! Report bytes are compared against goldens under fixtures/compat/golden/.
//! Drift fails with a hash pair, a first-difference diff, and the actual bytes
//! under .zig-cache/compat-actual/. An intentional contract change is made only
//! by `zig build test -Dupdate-compat` and committing the reviewed golden diff.

const std = @import("std");
const compat_options = @import("compat_options");
const main = @import("main.zig");
const util = @import("util.zig");
const output = @import("output.zig");
const findings_v1 = @import("findings.zig");

const cases_dir = "fixtures/compat/cases";
const golden_dir = "fixtures/compat/golden";
const actual_dir = ".zig-cache/compat-actual";
const golden_artifacts = [_][]const u8{ "report.json", "report.v2.json", "REPORT.md" };
const site_artifacts = [_][]const u8{ "index.html", "coverage.html", "density.html", "alignment.html", "exceptions.html", "changes.html", "audit.css" };

const GoldenCase = struct {
    name: []const u8,
    fixture: []const u8,
    args: []const []const u8 = &.{},
    exit: u8,
};

const golden_cases = [_]GoldenCase{
    .{ .name = "poetry", .fixture = "poetry", .exit = 1 },
    .{ .name = "poetry-scoped", .fixture = "poetry", .args = &.{"--collection=lorelog"}, .exit = 1 },
    .{ .name = "malformed", .fixture = "malformed", .exit = 1 },
    .{ .name = "unicode", .fixture = "unicode", .exit = 0 },
};

const Scratch = struct {
    tmp: std.testing.TmpDir,

    fn init() Scratch {
        return .{ .tmp = std.testing.tmpDir(.{}) };
    }

    fn deinit(self: *Scratch, io: std.Io) void {
        self.tmp.dir.close(io);
        self.tmp.parent_dir.deleteTree(io, &self.tmp.sub_path) catch {};
        self.tmp.parent_dir.close(io);
    }

    fn path(self: *const Scratch, a: std.mem.Allocator, name: []const u8) ![]const u8 {
        return std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/{s}", .{ self.tmp.sub_path, name });
    }
};

fn run(io: std.Io, a: std.mem.Allocator, root: []const u8, out: []const u8, extra: []const []const u8) !u8 {
    var args: std.ArrayList([]const u8) = .empty;
    try args.appendSlice(a, &.{ "boris-content-audit", "--mode=poetry", "--content-root=content", "--quiet" });
    try args.append(a, try std.fmt.allocPrint(a, "--root={s}", .{root}));
    try args.append(a, try std.fmt.allocPrint(a, "--policy={s}/policy.json", .{root}));
    try args.append(a, try std.fmt.allocPrint(a, "--out={s}", .{out}));
    try args.appendSlice(a, extra);
    return main.runTool(io, a, args.items);
}

fn readAt(io: std.Io, a: std.mem.Allocator, dir: []const u8, name: []const u8) ![]u8 {
    return output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ dir, name }), a);
}

fn writeAt(io: std.Io, a: std.mem.Allocator, dir: []const u8, name: []const u8, data: []const u8) !void {
    const p = try std.fmt.allocPrint(a, "{s}/{s}", .{ dir, name });
    try std.Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(p).?);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = data });
}

fn expectGolden(io: std.Io, a: std.mem.Allocator, case: []const u8, out: []const u8) !void {
    return expectGoldenArtifacts(io, a, case, out, &golden_artifacts);
}

fn expectGoldenArtifacts(io: std.Io, a: std.mem.Allocator, case: []const u8, out: []const u8, artifacts: []const []const u8) !void {
    const golden_case = try std.fmt.allocPrint(a, "{s}/{s}", .{ golden_dir, case });
    for (artifacts) |name| {
        const actual = try readAt(io, a, out, name);
        if (compat_options.update_compat) {
            try writeAt(io, a, golden_case, name, actual);
            continue;
        }
        const expected = readAt(io, a, golden_case, name) catch |err| {
            std.debug.print("compat: no golden {s}/{s}; record one with `zig build test -Dupdate-compat`\n", .{ golden_case, name });
            return err;
        };
        if (util.eql(expected, actual)) continue;
        const actual_case = try std.fmt.allocPrint(a, "{s}/{s}", .{ actual_dir, case });
        try writeAt(io, a, actual_case, name, actual);
        std.debug.print(
            \\compat drift: {s}/{s}
            \\  golden sha256 {s}
            \\  actual sha256 {s}
            \\  compare: diff -r {s} {s}
            \\  accidental drift is a regression; for an intentional contract
            \\  change run `zig build test -Dupdate-compat` and commit the reviewed
            \\  golden diff.
            \\
        , .{ case, name, try util.sha256Hex(a, expected), try util.sha256Hex(a, actual), golden_case, actual_case });
        try std.testing.expectEqualStrings(expected, actual);
    }
}

fn expectSameArtifacts(io: std.Io, a: std.mem.Allocator, out1: []const u8, out2: []const u8) !void {
    for (golden_artifacts ++ .{util.output_owner_marker}) |name| {
        try std.testing.expectEqualStrings(try readAt(io, a, out1, name), try readAt(io, a, out2, name));
    }
    for (site_artifacts) |name| {
        const rel = try std.fmt.allocPrint(a, "site/{s}", .{name});
        try std.testing.expectEqualStrings(try readAt(io, a, out1, rel), try readAt(io, a, out2, rel));
    }
}

fn expectEntries(io: std.Io, a: std.mem.Allocator, dir_path: []const u8, want: []const []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    var it = dir.iterate();
    while (try it.next(io)) |entry| try names.append(a, try a.dupe(u8, entry.name));
    util.sortStrings(a, names.items);
    const sorted = try a.dupe([]const u8, want);
    util.sortStrings(a, sorted);
    try std.testing.expectEqual(sorted.len, names.items.len);
    for (sorted, names.items) |w, n| try std.testing.expectEqualStrings(w, n);
}

test "compat: golden report bytes, exit class, and byte-identical repeat runs" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    for (golden_cases) |case| {
        const root = try std.fmt.allocPrint(a, "{s}/{s}", .{ cases_dir, case.fixture });
        const out1 = try scratch.path(a, try std.fmt.allocPrint(a, "{s}-1", .{case.name}));
        const out2 = try scratch.path(a, try std.fmt.allocPrint(a, "{s}-2", .{case.name}));
        try std.testing.expectEqual(case.exit, try run(io, a, root, out1, case.args));
        try std.testing.expectEqual(case.exit, try run(io, a, root, out2, case.args));
        try expectGolden(io, a, case.name, out1);
        try expectSameArtifacts(io, a, out1, out2);
    }
}

test "compat: symlinks and non-regular entries are skipped_entry rows" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const root = try scratch.path(a, "symlinks");
    const cwd = std.Io.Dir.cwd();
    try writeAt(io, a, root, "policy.json", try readAt(io, a, cases_dir ++ "/malformed", "policy.json"));
    try writeAt(io, a, root, "content/lorelog/ok.md", "---\nid: lorelog/OK\nparent: lorelog\nstatus: published\n---\n# ok\n");
    try writeAt(io, a, root, "outside/secret.md", "---\nid: lorelog/SECRET\nparent: lorelog\n---\n# never read\n");
    try cwd.symLink(io, "ok.md", try std.fmt.allocPrint(a, "{s}/content/lorelog/alias.md", .{root}), .{});
    try cwd.symLink(io, "../../outside/secret.md", try std.fmt.allocPrint(a, "{s}/content/lorelog/escape.md", .{root}), .{});
    try cwd.symLink(io, "lorelog", try std.fmt.allocPrint(a, "{s}/content/linked", .{root}), .{ .is_directory = true });
    try cwd.symLink(io, "../outside", try std.fmt.allocPrint(a, "{s}/content/lorelog/outside", .{root}), .{ .is_directory = true });

    const out1 = try scratch.path(a, "symlinks-1");
    const out2 = try scratch.path(a, "symlinks-2");
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, root, out1, &.{}));
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, root, out2, &.{}));
    try expectGolden(io, a, "symlinks", out1);
    try expectSameArtifacts(io, a, out1, out2);
}

test "compat: exit classes per input class" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const poetry = cases_dir ++ "/poetry";
    const clean = try scratch.path(a, "clean");
    try writeAt(io, a, clean, "policy.json", try readAt(io, a, cases_dir ++ "/malformed", "policy.json"));
    try writeAt(io, a, clean, "content/lorelog/ok.md", "---\nid: lorelog/OK\nparent: lorelog\nstatus: draft\n---\n# ok\n");
    const out = try scratch.path(a, "out");
    const baseline = try scratch.path(a, "baseline");
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, clean, baseline, &.{}));

    try std.testing.expectEqual(@as(u8, 0), try run(io, a, clean, out, &.{"--fail-on=policy"}));
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, poetry, out, &.{"--fail-on=none"}));
    try std.testing.expectEqual(@as(u8, 1), try run(io, a, poetry, out, &.{"--fail-on=structural"}));
    try std.testing.expectEqual(@as(u8, 1), try run(io, a, poetry, out, &.{"--fail-on=policy"}));

    try std.testing.expectEqual(@as(u8, 2), main.runTool(io, a, &.{ "boris-content-audit", "--mode=poetry", "--root=.", "--content-root=content" }));
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, clean, out, &.{"--no-such-flag"}));
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, clean, out, &.{"--fail-on=sometimes"}));
    try std.testing.expectEqual(@as(u8, 2), main.runTool(io, a, &.{ "boris-content-audit", "--root=.", "--content-root=../escape", "--out=x" }));

    try std.testing.expectEqual(@as(u8, 3), try run(io, a, clean, try std.fmt.allocPrint(a, "{s}/content/report", .{clean}), &.{}));
    const unowned = try scratch.path(a, "unowned");
    try writeAt(io, a, unowned, "keep.txt", "not ours\n");
    try std.testing.expectEqual(@as(u8, 3), try run(io, a, clean, unowned, &.{}));
    const linked_root = try scratch.path(a, "linked-root");
    try std.Io.Dir.cwd().symLink(io, "clean", linked_root, .{ .is_directory = true });
    try std.testing.expectEqual(@as(u8, 3), main.runTool(io, a, &.{
        "boris-content-audit",                                   "--content-root=content",
        try std.fmt.allocPrint(a, "--root={s}", .{linked_root}), try std.fmt.allocPrint(a, "--out={s}", .{out}),
    }));
    const missing_content = try scratch.path(a, "missing-content");
    try writeAt(io, a, missing_content, "policy.json", try readAt(io, a, clean, "policy.json"));
    try std.testing.expectEqual(@as(u8, 3), try run(io, a, missing_content, out, &.{}));

    const bad_policy = try scratch.path(a, "bad-policy");
    try writeAt(io, a, bad_policy, "policy.json", "{\"schema_version\": 2}");
    try writeAt(io, a, bad_policy, "content/lorelog/ok.md", "# ok\n");
    try std.testing.expectEqual(@as(u8, 4), try run(io, a, bad_policy, out, &.{}));
    const not_json = try scratch.path(a, "previous.json");
    try writeAt(io, a, try scratch.path(a, ""), "previous.json", "{not json");
    try std.testing.expectEqual(@as(u8, 4), try run(io, a, clean, out, &.{try std.fmt.allocPrint(a, "--previous-report={s}", .{not_json})}));
    const previous = try std.fmt.allocPrint(a, "--previous-report={s}/report.json", .{baseline});
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, clean, out, &.{previous}));
    try std.testing.expectEqual(@as(u8, 4), try run(io, a, clean, out, &.{ previous, "--collection=lorelog" }));
    try std.testing.expectEqual(@as(u8, 4), try run(io, a, poetry, out, &.{ previous, "--fail-on=none" }));
}

test "compat: output ownership" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const poetry = cases_dir ++ "/poetry";
    const parent = try scratch.path(a, "parent");
    const out = try std.fmt.allocPrint(a, "{s}/out", .{parent});
    const owned_set = golden_artifacts ++ .{ util.output_owner_marker, "site" };

    // Fresh, repeat (owned replacement), and narrower-format runs each leave
    // exactly the closed artifact set and no stage or backup sibling.
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, poetry, out, &.{"--fail-on=none"}));
    try expectEntries(io, a, out, &owned_set);
    try expectEntries(io, a, try std.fmt.allocPrint(a, "{s}/site", .{out}), &site_artifacts);
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, poetry, out, &.{"--fail-on=none"}));
    try expectEntries(io, a, parent, &.{"out"});
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, poetry, out, &.{ "--fail-on=none", "--format=json" }));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "report.json", "report.v2.json" });
    try std.testing.expectEqualStrings(util.output_owner_marker_content, try readAt(io, a, out, util.output_owner_marker));

    // A forged marker beside a foreign file is not ownership.
    const forged = try scratch.path(a, "forged");
    try writeAt(io, a, forged, util.output_owner_marker, util.output_owner_marker_content);
    try writeAt(io, a, forged, "notes.txt", "keep\n");
    try std.testing.expectEqual(@as(u8, 3), try run(io, a, poetry, forged, &.{"--fail-on=none"}));
    try std.testing.expectEqualStrings("keep\n", try readAt(io, a, forged, "notes.txt"));

    // A foreign directory at the backup path survives a refused publish.
    const backup = try std.fmt.allocPrint(a, "{s}{s}", .{ out, util.backup_suffix });
    try writeAt(io, a, backup, "mine.txt", "keep\n");
    try std.testing.expectEqual(@as(u8, 3), try run(io, a, poetry, out, &.{"--fail-on=none"}));
    try std.testing.expectEqualStrings("keep\n", try readAt(io, a, backup, "mine.txt"));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "report.json", "report.v2.json" });
}

// ---------------------------------------------------------------------------
// Generic mode (findings.v1)
// ---------------------------------------------------------------------------

const generic_root = "fixtures/generic";
const generic_pack = generic_root ++ "/filed-sample.rules.json";

fn runGeneric(io: std.Io, a: std.mem.Allocator, root: []const u8, pack: []const u8, out: []const u8, extra: []const []const u8) !u8 {
    var args: std.ArrayList([]const u8) = .empty;
    try args.appendSlice(a, &.{ "boris-content-audit", "--mode=generic", "--content-root=content", "--quiet" });
    try args.append(a, try std.fmt.allocPrint(a, "--root={s}", .{root}));
    try args.append(a, try std.fmt.allocPrint(a, "--rules={s}", .{pack}));
    try args.append(a, try std.fmt.allocPrint(a, "--out={s}", .{out}));
    try args.appendSlice(a, extra);
    return main.runTool(io, a, args.items);
}

fn hashContentTree(io: std.Io, a: std.mem.Allocator, root: []const u8) ![]const u8 {
    var dir = try std.Io.Dir.cwd().openDir(io, root, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(a);
    defer walker.deinit();
    var lines: std.ArrayList([]const u8) = .empty;
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const h = try output.hashFile(io, a, dir, entry.path);
        try lines.append(a, try std.fmt.allocPrint(a, "{s} {s}", .{ entry.path, h }));
    }
    util.sortStrings(a, lines.items);
    return std.mem.join(a, "\n", lines.items);
}

test "compat: generic findings golden, byte-identical repeats, closed artifact set, read-only source" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const before = try hashContentTree(io, a, generic_root);
    const out1 = try scratch.path(a, "generic-1");
    const out2 = try scratch.path(a, "generic-2");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out1, &.{}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out2, &.{}));
    try expectGoldenArtifacts(io, a, "generic", out1, &.{"findings.v1.json"});
    const bytes = try readAt(io, a, out1, "findings.v1.json");
    try std.testing.expectEqualStrings(bytes, try readAt(io, a, out2, "findings.v1.json"));
    try expectEntries(io, a, out1, &.{ util.output_owner_marker, "findings.v1.json" });
    try std.testing.expectEqualStrings(before, try hashContentTree(io, a, generic_root));

    // Owned replacement on repeat into the same directory.
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out1, &.{}));
    try std.testing.expectEqualStrings(bytes, try readAt(io, a, out1, "findings.v1.json"));

    // Semantic anchors, so a regenerated golden cannot silently lose the
    // evidence the fixtures exist for.
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{});
    const findings = doc.object.get("findings").?.array.items;
    var by_rule: std.StringHashMapUnmanaged(usize) = .empty;
    for (findings) |f| (try by_rule.getOrPutValue(a, f.object.get("rule_id").?.string, 0)).value_ptr.* += 1;
    try std.testing.expectEqual(@as(usize, 2), by_rule.get("aphorism-generic-endings").?);
    try std.testing.expectEqual(@as(usize, 2), by_rule.get("cross-record-verse").?);
    try std.testing.expectEqual(@as(usize, 4), by_rule.get("containment-vocabulary").?);
    try std.testing.expectEqual(@as(usize, 3), by_rule.get("dash-distribution").?);
    const ending = findings[1].object;
    try std.testing.expectEqualStrings("The system kept the ritual and misplaced the function.", ending.get("subject").?.object.get("text").?.string);
    try std.testing.expect(ending.get("blocking_intent").?.bool);
    const occ = ending.get("occurrences").?.array.items[0].object;
    try std.testing.expectEqualStrings("aphorisms/aph-001.md", occ.get("path").?.string);
    try std.testing.expectEqualStrings("aphorisms/APH-0001", occ.get("record_id").?.string);
    const src = try readAt(io, a, generic_root ++ "/content", "aphorisms/aph-001.md");
    const span = src[@intCast(occ.get("byte_start").?.integer)..@intCast(occ.get("byte_end").?.integer)];
    try std.testing.expectEqualStrings("**The system kept the ritual and misplaced the function.**", span);
    const inputs = doc.object.get("inputs").?.object;
    try std.testing.expectEqualStrings("invalid_utf8", inputs.get("not_inspected").?.array.items[0].object.get("reason").?.string);
    try std.testing.expectEqualStrings("unclosed_fence", inputs.get("inspection_issues").?.array.items[0].object.get("issues").?.array.items[0].string);
}

fn copyTree(io: std.Io, a: std.mem.Allocator, from: []const u8, to: []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, from, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(a);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        try writeAt(io, a, to, entry.path, try readAt(io, a, from, entry.path));
    }
}

fn replaceOnce(a: std.mem.Allocator, s: []const u8, needle: []const u8, with: []const u8) ![]const u8 {
    const at = std.mem.indexOf(u8, s, needle) orelse return error.TestUnexpectedResult;
    return std.mem.concat(a, u8, &.{ s[0..at], with, s[at + needle.len ..] });
}

fn findingWithSubject(doc: std.json.Value, prefix: []const u8) ?std.json.ObjectMap {
    for (doc.object.get("findings").?.array.items) |f| {
        if (std.mem.startsWith(u8, f.object.get("subject").?.object.get("text").?.string, prefix)) return f.object;
    }
    return null;
}

fn occurrenceIn(f: std.json.ObjectMap, path: []const u8) std.json.ObjectMap {
    for (f.get("occurrences").?.array.items) |o| {
        if (util.eql(o.object.get("path").?.string, path)) return o.object;
    }
    unreachable;
}

const verse_subjects = [_][]const u8{ "A record was signed in the night", "Binding by the word" };

test "compat: finding identity ignores line churn and moves; evidence digest tracks location changes only" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const root = try scratch.path(a, "corpus");
    try copyTree(io, a, generic_root ++ "/content", try std.fmt.allocPrint(a, "{s}/content", .{root}));
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const page = "lorelog/llg-0001.md";
    const original = try readAt(io, a, content, page);
    const runDoc = struct {
        fn f(io_: std.Io, a_: std.mem.Allocator, root_: []const u8, out: []const u8) !std.json.Value {
            try std.testing.expectEqual(@as(u8, 0), try runGeneric(io_, a_, root_, generic_pack, out, &.{}));
            return std.json.parseFromSliceLeaky(std.json.Value, a_, try readAt(io_, a_, out, "findings.v1.json"), .{});
        }
    }.f;
    const base = try runDoc(io, a, root, try scratch.path(a, "base"));

    // Line churn above both verse passages, and the two sections swapped:
    // every passage moves, none changes text, section, or record.
    const marginalia = original[std.mem.indexOf(u8, original, "## Marginalia").?..std.mem.indexOf(u8, original, "## Limerick").?];
    const limerick = original[std.mem.indexOf(u8, original, "## Limerick").?..];
    const moved_src = try std.mem.concat(a, u8, &.{
        try replaceOnce(a, original[0..std.mem.indexOf(u8, original, "## Marginalia").?], "## Overview", "A preface paragraph was added.\n\nAnd a second one.\n\n## Overview"),
        limerick,
        "\n",
        marginalia,
    });
    try writeAt(io, a, content, page, moved_src);
    const moved = try runDoc(io, a, root, try scratch.path(a, "moved"));
    for (verse_subjects) |subject| {
        const before = findingWithSubject(base, subject).?;
        const after = findingWithSubject(moved, subject).?;
        try std.testing.expectEqualStrings(before.get("finding_id").?.string, after.get("finding_id").?.string);
        try std.testing.expectEqualStrings(before.get("evidence_digest").?.string, after.get("evidence_digest").?.string);
        try std.testing.expect(occurrenceIn(before, page).get("line_start").?.integer != occurrenceIn(after, page).get("line_start").?.integer);
    }

    // Moving the haiku passage into another section keeps its identity but
    // changes its evidence (the occurrence's section path).
    try writeAt(io, a, content, page, try replaceOnce(a, original, "## Marginalia\n", "## Margin Notes\n"));
    const resectioned = try runDoc(io, a, root, try scratch.path(a, "resectioned"));
    const before = findingWithSubject(base, verse_subjects[1]).?;
    const after = findingWithSubject(resectioned, verse_subjects[1]).?;
    try std.testing.expectEqualStrings(before.get("finding_id").?.string, after.get("finding_id").?.string);
    try std.testing.expect(!util.eql(before.get("evidence_digest").?.string, after.get("evidence_digest").?.string));
    try std.testing.expectEqualStrings(findingWithSubject(base, verse_subjects[0]).?.get("evidence_digest").?.string, findingWithSubject(resectioned, verse_subjects[0]).?.get("evidence_digest").?.string);

    // Provenance separates what exists (catalog) from what it says (content).
    const prov = struct {
        fn f(doc: std.json.Value, k: []const u8) []const u8 {
            return doc.object.get("provenance").?.object.get(k).?.string;
        }
    }.f;
    try std.testing.expectEqualStrings(prov(base, "catalog_digest"), prov(resectioned, "catalog_digest"));
    try std.testing.expect(!util.eql(prov(base, "content_digest"), prov(resectioned, "content_digest")));
    try std.testing.expectEqualStrings(prov(base, "rule_pack_digest"), base.object.get("rule_pack").?.object.get("digest").?.string);
    try std.testing.expectEqual(@as(i64, findings_v1.revision), base.object.get("provenance").?.object.get("engine").?.object.get("findings_revision").?.integer);
}

fn findingsByRule(a: std.mem.Allocator, doc: std.json.Value, rule_id: []const u8) ![]const std.json.Value {
    var out: std.ArrayList(std.json.Value) = .empty;
    for (doc.object.get("findings").?.array.items) |f| {
        if (util.eql(f.object.get("rule_id").?.string, rule_id)) try out.append(a, f);
    }
    return out.items;
}

test "compat: schema 2 exclusions and reviewed exceptions annotate without suppressing" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const out = try scratch.path(a, "reviewed");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_root ++ "/filed-sample-reviewed.rules.json", out, &.{}));
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "findings.v1.json"), .{});
    const golden = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, "fixtures/compat/golden/generic", "findings.v1.json"), .{});
    try std.testing.expectEqual(@as(i64, 2), doc.object.get("rule_pack").?.object.get("schema_version").?.integer);

    // Rules without exclusions keep their schema 1 finding ids and findings.
    for ([_][]const u8{ "aphorism-generic-endings", "cross-record-verse", "containment-vocabulary" }) |rule| {
        const now = try findingsByRule(a, doc, rule);
        const before = try findingsByRule(a, golden, rule);
        try std.testing.expectEqual(before.len, now.len);
        for (before, now) |b, n| try std.testing.expectEqualStrings(b.object.get("finding_id").?.string, n.object.get("finding_id").?.string);
    }

    // The reviewed finding is still emitted, with every occurrence.
    const endings = try findingsByRule(a, doc, "aphorism-generic-endings");
    const reviewed = endings[1].object;
    try std.testing.expectEqual(@as(usize, 3), reviewed.get("occurrences").?.array.items.len);
    try std.testing.expectEqualStrings("ritual-ending-reviewed", reviewed.get("exception").?.object.get("id").?.string);
    try std.testing.expect(endings[0].object.get("exception").? == .null);
    const summary = doc.object.get("summary").?.object;
    try std.testing.expectEqual(@as(i64, 1), summary.get("excepted_findings").?.integer);
    try std.testing.expectEqual(@as(i64, 1), summary.get("unmatched_exceptions").?.integer);
    try std.testing.expectEqual(@as(i64, 11), summary.get("findings").?.integer);
    const exceptions = doc.object.get("exceptions").?.array.items;
    try std.testing.expectEqualStrings("ritual-ending-reviewed", exceptions[0].object.get("id").?.string);
    try std.testing.expect(exceptions[0].object.get("matched").?.bool);
    try std.testing.expect(!exceptions[1].object.get("matched").?.bool);

    // The scoped exclusion removes two sources from one rule only and names
    // the entry that matched nothing.
    const rules = doc.object.get("rules").?.array.items;
    const dash = rules[3].object;
    try std.testing.expectEqual(@as(i64, 2), dash.get("excluded_sources").?.integer);
    try std.testing.expectEqualStrings("lorelog/retired.md", dash.get("stale_exclusions").?.array.items[0].string);
    try std.testing.expectEqual(@as(i64, 0), rules[0].object.get("excluded_sources").?.integer);
    for (try findingsByRule(a, doc, "dash-distribution")) |f| {
        for (f.object.get("occurrences").?.array.items) |o| {
            const path = o.object.get("path").?.string;
            try std.testing.expect(!util.eql(path, "index.md") and !util.eql(path, "mascots/mascot-0001.md"));
        }
    }
}

const populations_root = "fixtures/populations";
const populations_pack = populations_root ++ "/filed-populations.rules.json";

fn objectWhere(items: []const std.json.Value, key: []const u8, value: []const u8) ?std.json.ObjectMap {
    for (items) |v| {
        if (util.eql(v.object.get(key).?.string, value)) return v.object;
    }
    return null;
}

fn spanText(io: std.Io, a: std.mem.Allocator, loc: std.json.ObjectMap) ![]const u8 {
    const src = try readAt(io, a, populations_root ++ "/content", loc.get("path").?.string);
    return src[@intCast(loc.get("byte_start").?.integer)..@intCast(loc.get("byte_end").?.integer)];
}

fn membershipIds(a: std.mem.Allocator, occ: std.json.ObjectMap) ![]const u8 {
    var ids: std.ArrayList(u8) = .empty;
    for (occ.get("memberships").?.array.items) |m| {
        try ids.print(a, "{s}/{s};", .{ m.object.get("population_id").?.string, m.object.get("role").?.string });
    }
    return ids.items;
}

const mechanisms_root = "fixtures/mechanisms";
const mechanisms_pack = mechanisms_root ++ "/mechanisms.rules.json";

test "compat: mechanisms golden, byte-identical repeats, read-only source" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const before = try hashContentTree(io, a, mechanisms_root);
    const out1 = try scratch.path(a, "mechanisms-1");
    const out2 = try scratch.path(a, "mechanisms-2");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, mechanisms_root, mechanisms_pack, out1, &.{}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, mechanisms_root, mechanisms_pack, out2, &.{}));
    try expectGoldenArtifacts(io, a, "mechanisms", out1, &.{"findings.v1.json"});
    try std.testing.expectEqualStrings(try readAt(io, a, out1, "findings.v1.json"), try readAt(io, a, out2, "findings.v1.json"));
    try std.testing.expectEqualStrings(before, try hashContentTree(io, a, mechanisms_root));
}

test "compat: populations golden, explicit grouping, divergences, and ambiguity" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const before = try hashContentTree(io, a, populations_root);
    const out1 = try scratch.path(a, "populations-1");
    const out2 = try scratch.path(a, "populations-2");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, populations_root, populations_pack, out1, &.{}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, populations_root, populations_pack, out2, &.{}));
    try expectGoldenArtifacts(io, a, "populations", out1, &.{"findings.v1.json"});
    const bytes = try readAt(io, a, out1, "findings.v1.json");
    try std.testing.expectEqualStrings(bytes, try readAt(io, a, out2, "findings.v1.json"));
    try std.testing.expectEqualStrings(before, try hashContentTree(io, a, populations_root));

    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{});
    const pops = doc.object.get("populations").?.object;
    const list = pops.get("list").?.array.items;

    // Exact copy: the haiku record and the copy nested under the mascot's
    // `## Haiku Log` > `### Boily` > `## Haikus` headings.
    const haiku = objectWhere(list, "population_id", "haiku-companions:haikus/HAI-0004").?;
    try std.testing.expectEqualStrings("exact", haiku.get("copy").?.string);
    const embedded = haiku.get("members").?.array.items[1].object;
    try std.testing.expectEqualStrings("embedded", embedded.get("role").?.string);
    try std.testing.expectEqualStrings("mascots/004.boily-mcplaterton.md", embedded.get("path").?.string);
    try std.testing.expectEqual(@as(i64, 10), embedded.get("blocks").?.integer);

    // A permitted wrong-looking association (APH-0013 belongs to M-0403)
    // resolves from the declared mapping alone and reports formatting only.
    const doorman = objectWhere(list, "population_id", "mascot-aphorisms:aphorisms/APH-0013").?;
    try std.testing.expectEqualStrings("resolved", doorman.get("status").?.string);
    try std.testing.expectEqualStrings("formatting_differs", doorman.get("copy").?.string);

    // Ambiguity stays ambiguous: no host member, no comparison.
    const conflict = objectWhere(list, "population_id", "haiku-companions:haikus/HAI-0900").?;
    try std.testing.expectEqualStrings("ambiguous", conflict.get("status").?.string);
    try std.testing.expectEqualStrings("conflicting_hosts", conflict.get("reason").?.string);
    try std.testing.expectEqual(@as(usize, 1), conflict.get("members").?.array.items.len);
    try std.testing.expect(conflict.get("measurements").? == .null);
    try std.testing.expectEqualStrings("duplicate_host_id", objectWhere(list, "population_id", "limerick-companions:limericks/LIM-0903").?.get("reason").?.string);
    try std.testing.expectEqualStrings("missing_host", objectWhere(list, "population_id", "haiku-companions:haikus/HAI-0901").?.get("reason").?.string);
    // A record with no evidence is not a population, whatever it repeats.
    try std.testing.expect(objectWhere(list, "population_id", "haiku-companions:haikus/HAI-0902") == null);
    const haiku_decl = objectWhere(pops.get("declarations").?.array.items, "id", "haiku-companions").?;
    try std.testing.expectEqualStrings("haikus/HAI-0999", haiku_decl.get("stale_mappings").?.array.items[0].string);

    // Precise divergence: one stanza differs by an apostrophe only.
    const findings = doc.object.get("findings").?.array.items;
    var seal: ?std.json.ObjectMap = null;
    for (findings) |f| {
        if (util.eql(f.object.get("rule_id").?.string, "divergent-companions") and
            util.eql(f.object.get("subject").?.object.get("text").?.string, "limerick-companions:limericks/LIM-LC-0004-SOFT-GREEN-SEAL")) seal = f.object;
    }
    const div = seal.?.get("divergences").?.array.items[0].object;
    try std.testing.expectEqualStrings("text_differs", div.get("kind").?.string);
    const standalone_text = try spanText(io, a, div.get("standalone").?.object);
    const embedded_text = try spanText(io, a, div.get("embedded").?.object);
    try std.testing.expect(std.mem.indexOf(u8, standalone_text, "what's next") != null);
    try std.testing.expect(std.mem.indexOf(u8, embedded_text, "what\u{2019}s next") != null);

    // Physical occurrences carry the explicit grouping when one exists: the
    // LC-04 stanza copied into M-0004 has no evidence, so it has none.
    var checked_grouping = false;
    for (findings) |f| {
        const fo = f.object;
        if (!util.eql(fo.get("rule_id").?.string, "cross-record-verse")) continue;
        if (!std.mem.startsWith(u8, fo.get("subject").?.object.get("text").?.string, "A seal with a soft shade of green")) continue;
        const occs = fo.get("occurrences").?.array.items;
        try std.testing.expectEqualStrings("limerick-companions:limericks/LIM-LC-0004-SOFT-GREEN-SEAL/standalone;", try membershipIds(a, occs[0].object));
        try std.testing.expectEqualStrings("mascots/004.boily-mcplaterton.md", occs[1].object.get("path").?.string);
        try std.testing.expectEqualStrings("", try membershipIds(a, occs[1].object));
        try std.testing.expectEqualStrings("limerick-companions:limericks/LIM-LC-0004-SOFT-GREEN-SEAL/embedded;", try membershipIds(a, occs[2].object));
        checked_grouping = true;
    }
    try std.testing.expect(checked_grouping);

    // The intentional refrain stays a finding, annotated by its review.
    var refrain_reviewed = false;
    for (findings) |f| {
        if (util.eql(f.object.get("subject").?.object.get("text").?.string, "The record now looks official.")) {
            refrain_reviewed = f.object.get("exception").?.object.get("id").? == .string;
            try std.testing.expectEqual(@as(i64, 3), f.object.get("occurrence_count").?.integer);
        }
    }
    try std.testing.expect(refrain_reviewed);

    // Repeated section organization is evidence, keyed by the outline.
    var outlines: usize = 0;
    for (findings) |f| {
        if (!util.eql(f.object.get("rule_id").?.string, "host-outlines")) continue;
        outlines += 1;
        try std.testing.expectEqualStrings("## Related Limericks", f.object.get("subject").?.object.get("text").?.string);
        try std.testing.expectEqualStrings("outline", f.object.get("subject").?.object.get("kind").?.string);
        try std.testing.expectEqual(@as(i64, 2), f.object.get("measurements").?.object.get("records").?.integer);
    }
    try std.testing.expectEqual(@as(usize, 1), outlines);
}

test "compat: generic mode exit classes and flag isolation" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);
    const out = try scratch.path(a, "out");

    // Usage (2): missing --rules, poetry-only flags in generic mode, --rules in poetry mode.
    try std.testing.expectEqual(@as(u8, 2), main.runTool(io, a, &.{ "boris-content-audit", "--mode=generic", "--root=.", "--out=x" }));
    for ([_][]const u8{ "--policy=p.json", "--previous-report=r.json", "--collection=lorelog", "--format=json", "--fail-on=none", "--textile", "--cooklang" }) |flag| {
        try std.testing.expectEqual(@as(u8, 2), try runGeneric(io, a, generic_root, generic_pack, out, &.{flag}));
    }
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, cases_dir ++ "/poetry", out, &.{"--rules=" ++ generic_pack}));
    try std.testing.expectEqual(@as(u8, 2), try runGeneric(io, a, generic_root, "", out, &.{}));

    // Contract (4): missing, malformed, or rejected rule pack.
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, try scratch.path(a, "absent.json"), out, &.{}));
    const bad = try scratch.path(a, "bad.json");
    try writeAt(io, a, try scratch.path(a, ""), "bad.json", "{\"format\":\"boris-content-audit-rule-pack\",\"schema_version\":1,\"pack_id\":\"p\",\"pack_version\":\"1\",\"rules\":[{\"id\":\"r\",\"module\":\"text.regex\",\"module_version\":1}]}");
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, bad, out, &.{}));

    // I/O and ownership (3): output inside the content root, unowned output.
    try std.testing.expectEqual(@as(u8, 3), try runGeneric(io, a, generic_root, generic_pack, generic_root ++ "/content/out", &.{}));
    const unowned = try scratch.path(a, "unowned");
    try writeAt(io, a, unowned, "keep.txt", "not ours\n");
    try std.testing.expectEqual(@as(u8, 3), try runGeneric(io, a, generic_root, generic_pack, unowned, &.{}));
    try std.testing.expectEqualStrings("not ours\n", try readAt(io, a, unowned, "keep.txt"));

    // Both modes own each other's output trees (same marker, closed set).
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out, &.{"--revision=rev-1"}));
    try std.testing.expect(std.mem.indexOf(u8, try readAt(io, a, out, "findings.v1.json"), "\"revision\": \"rev-1\"") != null);
    try std.testing.expectEqual(@as(u8, 0), try run(io, a, cases_dir ++ "/poetry", out, &.{ "--fail-on=none", "--format=json" }));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "report.json", "report.v2.json" });
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out, &.{}));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "findings.v1.json" });
}

test "compat: generic pathological and truncated inputs hit explicit bounds" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const root = try scratch.path(a, "pathological");
    const max_source = @import("frontmatter.zig").max_source_bytes;
    const oversized = try a.alloc(u8, max_source + 1);
    @memset(oversized, 'x');
    var blocks: std.ArrayList(u8) = .empty;
    for (0..@import("inspect.zig").max_blocks_per_source + 100) |_| try blocks.appendSlice(a, "a\n\n");
    var openers: std.ArrayList(u8) = .empty;
    for (0..120_000) |_| try openers.appendSlice(a, "`[a(<!--");
    try writeAt(io, a, root, "content/x/oversized.md", oversized);
    try writeAt(io, a, root, "content/x/blocks.md", blocks.items);
    try writeAt(io, a, root, "content/x/openers.md", openers.items);
    try writeAt(io, a, root, "content/x/truncated.md", "---\nid: x/truncated\ntitle: cut");
    try writeAt(io, a, root, "content/x/unclosed.md", "text\n<!-- never closed\n\n```\n");

    const out = try scratch.path(a, "pathological-out");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, root, generic_pack, out, &.{}));
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "findings.v1.json"), .{});
    const inputs = doc.object.get("inputs").?.object;
    try std.testing.expectEqual(@as(i64, 5), inputs.get("audited").?.integer);
    try std.testing.expectEqual(@as(i64, 3), inputs.get("inspected").?.integer);
    const skipped = inputs.get("not_inspected").?.array.items;
    try std.testing.expectEqualStrings("x/oversized.md", skipped[0].object.get("path").?.string);
    try std.testing.expectEqualStrings("oversized", skipped[0].object.get("reason").?.string);
    try std.testing.expectEqualStrings("unclosed_frontmatter", skipped[1].object.get("reason").?.string);
    const issues = inputs.get("inspection_issues").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), issues.len);
    try std.testing.expectEqualStrings("x/blocks.md", issues[0].object.get("path").?.string);
    try std.testing.expectEqualStrings("block_limit", issues[0].object.get("issues").?.array.items[0].string);
    try std.testing.expectEqualStrings("x/unclosed.md", issues[1].object.get("path").?.string);
    try std.testing.expectEqualStrings("unclosed_comment", issues[1].object.get("issues").?.array.items[0].string);
}

// ---------------------------------------------------------------------------
// Baselines (baseline.v1.json)
// ---------------------------------------------------------------------------

const baseline_root = "fixtures/baseline";
const baseline_pack = baseline_root ++ "/current.rules.json";
/// The previous run: the sample pack over fixtures/generic, as pinned.
const baseline_previous = golden_dir ++ "/generic/findings.v1.json";

fn entryWhere(doc: std.json.Value, class: []const u8, subject_prefix: []const u8) ?std.json.ObjectMap {
    for (doc.object.get("findings").?.array.items) |e| {
        if (util.eql(e.object.get("class").?.string, class) and
            std.mem.startsWith(u8, e.object.get("subject").?.object.get("text").?.string, subject_prefix)) return e.object;
    }
    return null;
}

test "compat: baseline golden classifies every finding factually" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const out1 = try scratch.path(a, "baseline-1");
    const out2 = try scratch.path(a, "baseline-2");
    const prev = "--previous-findings=" ++ baseline_previous;
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, out1, &.{prev}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, out2, &.{prev}));
    try expectGoldenArtifacts(io, a, "baseline", out1, &.{"baseline.v1.json"});
    const bytes = try readAt(io, a, out1, "baseline.v1.json");
    try std.testing.expectEqualStrings(bytes, try readAt(io, a, out2, "baseline.v1.json"));
    try expectEntries(io, a, out1, &.{ util.output_owner_marker, "findings.v1.json", "baseline.v1.json" });

    // findings.v1.json does not depend on the previous input.
    const plain = try scratch.path(a, "baseline-plain");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, plain, &.{}));
    try std.testing.expectEqualStrings(try readAt(io, a, plain, "findings.v1.json"), try readAt(io, a, out1, "findings.v1.json"));
    try expectEntries(io, a, plain, &.{ util.output_owner_marker, "findings.v1.json" });

    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{});
    const statuses = doc.object.get("rules").?.array.items;
    const want_status = [_][2][]const u8{
        .{ "renamed", "aphorism-endings" },                .{ "same", "cross-record-verse" },
        .{ "instance_changed", "containment-vocabulary" }, .{ "added", "aphorism-outlines" },
        .{ "removed", "" },
    };
    try std.testing.expectEqual(want_status.len, statuses.len);
    for (want_status, statuses) |w, s| {
        try std.testing.expectEqualStrings(w[0], s.object.get("status").?.string);
        if (w[1].len > 0) try std.testing.expectEqualStrings(w[1], s.object.get("rule_id").?.string);
    }
    try std.testing.expectEqualStrings("dash-distribution", statuses[4].object.get("previous_rule_id").?.string);

    // A rename keeps findings comparable; a moved passage is unchanged.
    try std.testing.expect(entryWhere(doc, "unchanged", "Relief remained outside scope.") != null);
    try std.testing.expect(entryWhere(doc, "unchanged", "Binding by the word") != null);
    const ritual = entryWhere(doc, "evidence_changed", "The system kept the ritual").?;
    try std.testing.expectEqualStrings(ritual.get("finding_id").?.string, ritual.get("previous_finding_id").?.string);
    try std.testing.expect(entryWhere(doc, "introduced", "Silence entered the record") != null);
    try std.testing.expect(entryWhere(doc, "no_longer_observed", "A record was signed in the night") != null);
    // Changed and removed instances are not reported as resolved or new.
    try std.testing.expect(entryWhere(doc, "rule_instance_changed", "contained") != null);
    try std.testing.expect(entryWhere(doc, "excluded_by_rulepack", "\u{2014}") != null);
    try std.testing.expect(entryWhere(doc, "rule_added", "#") != null);
    const summary = doc.object.get("summary").?.object;
    try std.testing.expectEqual(@as(i64, 0), summary.get("beyond_finding_cap").?.integer);
    try std.testing.expectEqual(@as(i64, 3), summary.get("excluded_by_rulepack").?.integer);
    const changed = doc.object.get("changed").?.object;
    try std.testing.expect(changed.get("rule_pack").?.bool and changed.get("catalog").?.bool and changed.get("content").?.bool);
    try std.testing.expect(!changed.get("engine").?.bool);
}

test "compat: previous findings are bounded inputs with exact contract refusals" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);
    const out = try scratch.path(a, "out");
    const dir = try scratch.path(a, "inputs");

    // Usage (2): poetry mode refuses the generic-only flag.
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, cases_dir ++ "/poetry", out, &.{"--previous-findings=" ++ baseline_previous}));

    // Contract (4): absent, a symlink, a poetry report, another pack id,
    // another content root, a pre-revision-5 document.
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--previous-findings={s}/absent.json", .{dir})}));
    try writeAt(io, a, dir, "real.json", try readAt(io, a, golden_dir ++ "/generic", "findings.v1.json"));
    try std.Io.Dir.cwd().symLink(io, "real.json", try std.fmt.allocPrint(a, "{s}/link.json", .{dir}), .{});
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--previous-findings={s}/link.json", .{dir})}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--previous-findings={s}/real.json", .{dir})}));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_pack, out, &.{"--previous-findings=" ++ golden_dir ++ "/poetry/report.json"}));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_root ++ "/filed-sample-reviewed.rules.json", out, &.{"--previous-findings=" ++ baseline_previous}));
    const findings_bytes = try readAt(io, a, golden_dir ++ "/generic", "findings.v1.json");
    try writeAt(io, a, dir, "other-root.json", try replaceOnce(a, findings_bytes, "\"content_root\": \"content\"", "\"content_root\": \"site\""));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--previous-findings={s}/other-root.json", .{dir})}));
    try writeAt(io, a, dir, "rev4.json", try replaceOnce(a, findings_bytes, try std.fmt.allocPrint(a, "\"findings_revision\": {d}", .{findings_v1.revision}), "\"findings_revision\": 4"));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, generic_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--previous-findings={s}/rev4.json", .{dir})}));

    // The previous findings may be the ones this run replaces; an unchanged
    // corpus compares as entirely unchanged.
    const prev_in_out = try std.fmt.allocPrint(a, "--previous-findings={s}/findings.v1.json", .{out});
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, out, &.{prev_in_out}));
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "baseline.v1.json"), .{});
    const summary = doc.object.get("summary").?.object;
    var it = summary.iterator();
    while (it.next()) |kv| {
        if (!util.eql(kv.key_ptr.*, "unchanged")) try std.testing.expectEqual(@as(i64, 0), kv.value_ptr.integer);
    }
    try std.testing.expectEqual(@as(i64, 11), summary.get("unchanged").?.integer);
}

test "compat: declared continuity compares across a deliberate rule migration, never inferred" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const out = try scratch.path(a, "continued");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_root ++ "/continued.rules.json", out, &.{"--previous-findings=" ++ baseline_previous}));
    try expectGoldenArtifacts(io, a, "baseline-continued", out, &.{"baseline.v1.json"});
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "baseline.v1.json"), .{});

    const rules = doc.object.get("rules").?.array.items;
    try std.testing.expectEqualStrings("continued", rules[1].object.get("status").?.string);
    try std.testing.expectEqualStrings("dash-rule-split", rules[1].object.get("continuity").?.string);
    try std.testing.expectEqualStrings("dash-distribution", rules[1].object.get("previous_rule_id").?.string);
    // A declaration whose predecessor is absent creates no continuity.
    try std.testing.expectEqualStrings("instance_changed", rules[2].object.get("status").?.string);
    const declared = doc.object.get("continuity").?.array.items;
    try std.testing.expect(declared[0].object.get("matched").?.bool);
    try std.testing.expect(!declared[1].object.get("matched").?.bool);

    // Across the migration the em dash is the same subject with new
    // evidence (the mascot record is now excluded); the semicolon is no
    // longer measured by the successor at all.
    const dash = entryWhere(doc, "evidence_changed", "\u{2014}").?;
    try std.testing.expectEqualStrings("dash-rule-split", dash.get("continuity").?.string);
    try std.testing.expect(!util.eql(dash.get("finding_id").?.string, dash.get("previous_finding_id").?.string));
    try std.testing.expect(entryWhere(doc, "excluded_by_rulepack", ";") != null);
    try std.testing.expect(entryWhere(doc, "no_longer_observed", ";") == null);
    try std.testing.expect(entryWhere(doc, "rule_instance_changed", "contained") != null);
}

test "compat: the run-cost manifest is opt-in and outside the byte-stable artifacts" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    const out = try scratch.path(a, "costed");
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, cases_dir ++ "/poetry", out, &.{"--run-cost"}));
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, out, &.{ "--run-cost", "--previous-findings=" ++ baseline_previous }));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "findings.v1.json", "baseline.v1.json", "run-cost.v1.json" });
    try std.testing.expectEqualStrings(try readAt(io, a, golden_dir ++ "/baseline", "baseline.v1.json"), try readAt(io, a, out, "baseline.v1.json"));
    const plain = try scratch.path(a, "plain");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, plain, &.{}));
    try std.testing.expectEqualStrings(try readAt(io, a, plain, "findings.v1.json"), try readAt(io, a, out, "findings.v1.json"));

    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "run-cost.v1.json"), .{});
    try std.testing.expectEqualStrings("boris-content-audit-run-cost", doc.object.get("format").?.string);
    try std.testing.expect(!doc.object.get("canonical").?.bool);
    const volume = doc.object.get("volume").?.object;
    try std.testing.expectEqual(@as(i64, 4), volume.get("rules").?.integer);
    try std.testing.expectEqual(@as(i64, 11), volume.get("previous_findings").?.integer);
    var names: std.ArrayList(u8) = .empty;
    for (doc.object.get("phases").?.array.items) |p| try names.print(a, "{s}:{s} ", .{ p.object.get("kind").?.string, p.object.get("name").?.string });
    try std.testing.expectEqualStrings("input:rule_pack input:previous_findings catalog:load index:blocks index:content_mask index:passages index:sentences " ++
        "rule:aphorism-endings rule:cross-record-verse rule:containment-vocabulary rule:aphorism-outlines emit:findings.v1.json emit:baseline.v1.json ", names.items);
    var allocated: i64 = 0;
    for (doc.object.get("phases").?.array.items) |p| allocated += p.object.get("alloc_bytes").?.integer;
    try std.testing.expect(allocated > 0 and allocated <= doc.object.get("total").?.object.get("alloc_bytes").?.integer);
    names.clearRetainingCapacity();
    for (doc.object.get("modules").?.array.items) |m| try names.print(a, "{s}:{d} ", .{ m.object.get("module").?.string, m.object.get("rules").?.integer });
    try std.testing.expectEqualStrings("text.repeated-sentences:1 text.exact-duplicate-passages:1 text.literal-inventory:1 structure.section-fingerprints:1 ", names.items);
    names.clearRetainingCapacity();
    for (doc.object.get("indexes").?.array.items) |x| try names.print(a, "{s}:{d}/{d} ", .{ x.object.get("index").?.string, x.object.get("builds").?.integer, x.object.get("consumers").?.integer });
    try std.testing.expectEqualStrings("blocks:1/4 content_mask:1/2 passages:1/1 sentences:1/1 ", names.items);

    // A later run without the flag replaces the manifest away.
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, baseline_root, baseline_pack, out, &.{}));
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "findings.v1.json" });
}

// ---------------------------------------------------------------------------
// Optional boris scan conformance (scan-conformance.v1.json)
// ---------------------------------------------------------------------------

const scan_root = "fixtures/scan";

test "compat: boris scan conformance passes or names each difference, and Boris is never required" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch = Scratch.init();
    defer scratch.deinit(io);

    // The malformed corpus: one precise, documented difference.
    const out = try scratch.path(a, "scan");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, scan_root, generic_pack, out, &.{"--scan-model=" ++ scan_root ++ "/boris-scan.json"}));
    try expectGoldenArtifacts(io, a, "scan", out, &.{"scan-conformance.v1.json"});
    try expectEntries(io, a, out, &.{ util.output_owner_marker, "findings.v1.json", "scan-conformance.v1.json" });
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, out, "scan-conformance.v1.json"), .{});
    const diffs = doc.object.get("differences").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), diffs.len);
    try std.testing.expectEqualStrings("frontmatter_acceptance", diffs[0].object.get("check").?.string);
    try std.testing.expectEqualStrings("lorelog/legacy.md", diffs[0].object.get("path").?.string);
    try std.testing.expectEqualStrings("EFRONTMATTER", diffs[0].object.get("scan_diagnostics").?.array.items[0].object.get("code").?.string);
    const checks = doc.object.get("summary").?.object.get("checks").?.object;
    try std.testing.expectEqual(@as(i64, 7), checks.get("identity").?.object.get("agree").?.integer);
    try std.testing.expectEqual(@as(i64, 13), checks.get("presence").?.object.get("agree").?.integer);

    // The generic sample conforms on every compared source.
    const gen = try scratch.path(a, "scan-generic");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, gen, &.{"--scan-model=" ++ scan_root ++ "/generic.boris-scan.json"}));
    const gdoc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, gen, "scan-conformance.v1.json"), .{});
    try std.testing.expect(gdoc.object.get("summary").?.object.get("conforms").?.bool);
    // The findings never depend on the oracle.
    try std.testing.expectEqualStrings(try readAt(io, a, golden_dir ++ "/generic", "findings.v1.json"), try readAt(io, a, gen, "findings.v1.json"));

    // A scan of another tree reports presence differences, not a merge.
    const cross = try scratch.path(a, "scan-cross");
    try std.testing.expectEqual(@as(u8, 0), try runGeneric(io, a, generic_root, generic_pack, cross, &.{"--scan-model=" ++ scan_root ++ "/boris-scan.json"}));
    const cdoc = try std.json.parseFromSliceLeaky(std.json.Value, a, try readAt(io, a, cross, "scan-conformance.v1.json"), .{});
    try std.testing.expect(cdoc.object.get("summary").?.object.get("checks").?.object.get("presence").?.object.get("differ").?.integer > 0);

    // Usage (2) in poetry mode; contract (4) for another label, another
    // format, or a symlinked input.
    try std.testing.expectEqual(@as(u8, 2), try run(io, a, cases_dir ++ "/poetry", out, &.{"--scan-model=" ++ scan_root ++ "/boris-scan.json"}));
    const dir = try scratch.path(a, "scan-inputs");
    const scan_bytes = try readAt(io, a, scan_root, "boris-scan.json");
    try writeAt(io, a, dir, "site.json", try replaceOnce(a, scan_bytes, "\"contentRoot\": \"content\"", "\"contentRoot\": \"site\""));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, scan_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--scan-model={s}/site.json", .{dir})}));
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, scan_root, generic_pack, out, &.{"--scan-model=" ++ golden_dir ++ "/generic/findings.v1.json"}));
    try writeAt(io, a, dir, "real.json", scan_bytes);
    try std.Io.Dir.cwd().symLink(io, "real.json", try std.fmt.allocPrint(a, "{s}/link.json", .{dir}), .{});
    try std.testing.expectEqual(@as(u8, 4), try runGeneric(io, a, scan_root, generic_pack, out, &.{try std.fmt.allocPrint(a, "--scan-model={s}/link.json", .{dir})}));
}
