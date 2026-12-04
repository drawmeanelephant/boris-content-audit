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
    const golden_case = try std.fmt.allocPrint(a, "{s}/{s}", .{ golden_dir, case });
    for (golden_artifacts) |name| {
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
