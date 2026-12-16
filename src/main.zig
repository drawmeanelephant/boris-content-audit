//! boris-content-audit — standalone deterministic source-content audit tool.
//!
//! Reads a Boris content tree, audits poetry coverage against a policy, and
//! writes an atomically replaced, tool-owned report tree. Never writes to the
//! audited source. Never executes embedded content. No network. No product
//! compiler imports.
//!
//! Exit codes:
//!   0  audit completed and no selected failure class was triggered
//!   1  findings selected by --fail-on were present
//!   2  usage error
//!   3  I/O or output-ownership error
//!   4  malformed policy or previous-report contract (malformed source files
//!      are reported as findings and can trigger exit 1)

const std = @import("std");
const util = @import("util.zig");
const cli = @import("cli.zig");
const policy_mod = @import("policy.zig");
const audit_mod = @import("audit.zig");
const frontmatter_mod = @import("frontmatter.zig");
const output = @import("output.zig");
const report_json = @import("report_json.zig");
const report_md = @import("report_md.zig");
const report_html = @import("report_html.zig");
const rulepack = @import("rulepack.zig");
const catalog = @import("catalog.zig");
const modules = @import("modules.zig");
const findings_v1 = @import("findings.zig");
const baseline_mod = @import("baseline.zig");
const run_cost = @import("run_cost.zig");
const indexes_mod = @import("indexes.zig");
const scan_conformance = @import("scan_conformance.zig");
const build_info = @import("build_info");

const ExitCode = enum(u8) {
    success = 0,
    findings = 1,
    usage = 2,
    io_error = 3,
    contract = 4,
};

/// Diagnostics channel. The Zig 0.16.0 build runner fails the `zig build test`
/// step when the test binary writes to stdout/stderr (listen-mode protocol
/// quirk), so diagnostics are elided in test builds; the real CLI is
/// unaffected and still reports every diagnostic to stderr.
fn diag(comptime fmt: []const u8, args: anytype) void {
    if (!@import("builtin").is_test) std.debug.print(fmt, args);
}

pub fn main(init: std.process.Init) u8 {
    const io = init.io;
    const a = init.arena.allocator();

    const args_z = init.minimal.args.toSlice(a) catch {
        diag("boris-content-audit: failed to read process arguments\n", .{});
        return @backingInt(ExitCode.usage);
    };
    var args_list: std.ArrayList([]const u8) = .empty;
    for (args_z) |arg| args_list.append(a, arg) catch return @backingInt(ExitCode.usage);
    return runTool(io, a, args_list.items);
}

/// Lexical absolute path normalization (no symlink resolution; symlink
/// components are refused separately). `--root` and `--out` parent segments
/// are resolved lexically so common forms such as `--root=..` work. This is
/// intentionally only a spelling normalization: filesystem identity, not
/// this string comparison, is the safety decision for aliasing.
fn normalizeAbs(gpa: std.mem.Allocator, cwd_abs: []const u8, path: []const u8) ![]u8 {
    return std.fs.path.resolveAllocPosix(gpa, &.{ cwd_abs, path });
}

/// Validate that a relative content-root spelling remains beneath `--root`
/// after lexical dot-segment resolution and names a real child directory.
/// Unlike `--root`/`--out`, this value may not escape its base because it is
/// joined to the trusted root rather than interpreted as a host path.
fn validateRelativeContentRoot(path: []const u8) bool {
    var depth: usize = 0;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or util.eql(part, ".")) continue;
        if (util.eql(part, "..")) {
            if (depth == 0) return false;
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    return depth > 0;
}

fn pathsOverlap(a: []const u8, b: []const u8) bool {
    if (b.len == 1 and b[0] == '/') return true;
    return std.mem.startsWith(u8, a, b) and (a.len == b.len or (a.len > b.len and a[b.len] == '/'));
}

fn getCwdAlloc(io: std.Io, gpa: std.mem.Allocator) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try std.process.currentPath(io, &buf);
    return try gpa.dupe(u8, buf[0..n]);
}

fn buildInfoJson(gpa: std.mem.Allocator) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.appendSlice(gpa, "{\"format\": ");
    try util.appendJsonString(&buf, gpa, "boris-content-audit-build-info");
    try buf.appendSlice(gpa, ", \"schemaVersion\": ");
    try util.appendJsonString(&buf, gpa, "1");
    try buf.appendSlice(gpa, ", \"version\": ");
    try util.appendJsonString(&buf, gpa, util.release_id);
    try buf.appendSlice(gpa, ", \"vcsRevision\": ");
    try util.appendJsonString(&buf, gpa, build_info.vcs_revision);
    try buf.appendSlice(gpa, "}");
    return try buf.toOwnedSlice(gpa);
}

fn writeStdoutAll(io: std.Io, text: []const u8) !void {
    var stdout_buffer: [512]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buffer);
    try stdout_writer.interface.writeAll(text);
    try stdout_writer.interface.flush();
}

fn writeStdoutLine(io: std.Io, line: []const u8) !void {
    var stdout_buffer: [512]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buffer);
    try stdout_writer.interface.writeAll(line);
    try stdout_writer.interface.writeAll("\n");
    try stdout_writer.interface.flush();
}

pub fn runTool(io: std.Io, gpa: std.mem.Allocator, args: []const []const u8) u8 {
    const options = cli.parseOptions(gpa, args) catch |err| {
        diag("boris-content-audit: usage error: {s}\n\n", .{@errorName(err)});
        diag("{s}", .{cli.help_text});
        return @backingInt(ExitCode.usage);
    };

    if (options.help) {
        writeStdoutAll(io, cli.help_text) catch {
            diag("boris-content-audit: could not write help to stdout\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        return @backingInt(ExitCode.success);
    }

    if (options.version) {
        writeStdoutLine(io, cli.tool_id) catch {
            diag("boris-content-audit: could not write version to stdout\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        return @backingInt(ExitCode.success);
    }

    if (options.build_info) {
        const line = buildInfoJson(gpa) catch {
            diag("boris-content-audit: out of memory building build-info output\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        writeStdoutLine(io, line) catch {
            diag("boris-content-audit: could not write build-info to stdout\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        return @backingInt(ExitCode.success);
    }

    if (options.out_dir == null) {
        diag("boris-content-audit: --out=DIR is required\n\n{s}", .{cli.help_text});
        return @backingInt(ExitCode.usage);
    }
    // Normalize --out by stripping trailing slashes so the sibling stage and
    // backup paths are truly siblings (never nested inside the output dir).
    var out_dir: []const u8 = options.out_dir.?;
    if (out_dir.len > 1) {
        while (out_dir.len > 1 and out_dir[out_dir.len - 1] == '/') out_dir = out_dir[0 .. out_dir.len - 1];
    }
    // content-root must be a relative dir beneath root.
    if (options.content_root.len == 0 or options.content_root[0] == '/') {
        diag("boris-content-audit: --content-root must be a relative directory\n", .{});
        return @backingInt(ExitCode.usage);
    }
    if (options.content_root[0] == '.' and (options.content_root.len == 1 or options.content_root[1] == '/')) {
        if (util.eql(options.content_root, ".") or std.mem.startsWith(u8, options.content_root, "./")) {
            diag("boris-content-audit: --content-root must not be '.' or './...' (use a named relative dir)\n", .{});
            return @backingInt(ExitCode.usage);
        }
    }
    if (!validateRelativeContentRoot(options.content_root)) {
        diag("boris-content-audit: --content-root escapes --root\n", .{});
        return @backingInt(ExitCode.usage);
    }

    const cwd_abs = getCwdAlloc(io, gpa) catch |err| {
        diag("boris-content-audit: getcwd failed: {s}\n", .{@errorName(err)});
        return @backingInt(ExitCode.io_error);
    };
    const root_abs = normalizeAbs(gpa, cwd_abs, options.root_dir) catch {
        diag("boris-content-audit: invalid --root path\n", .{});
        return @backingInt(ExitCode.usage);
    };
    const content_abs = normalizeAbs(gpa, root_abs, options.content_root) catch {
        diag("boris-content-audit: --content-root escapes --root\n", .{});
        return @backingInt(ExitCode.usage);
    };
    const out_abs = normalizeAbs(gpa, cwd_abs, out_dir) catch {
        diag("boris-content-audit: invalid --out path\n", .{});
        return @backingInt(ExitCode.usage);
    };

    // Safety: refuse source/output overlap (either direction), first by the
    // normalized spelling and then by filesystem identity. The identity check
    // covers case-insensitive path spellings, symlink aliases, and bind mounts
    // that no lexical comparison can represent.
    if (pathsOverlap(out_abs, content_abs) or pathsOverlap(content_abs, out_abs)) {
        diag("boris-content-audit: refused: output dir overlaps the content root\n", .{});
        return @backingInt(ExitCode.io_error);
    }
    // Safety: refuse symlink traversal on the audited root and output path.
    // Both checks run on canonical absolute spellings, so absolute and relative
    // forms are inspected identically: every existing path component is probed
    // for symlinks starting at the filesystem root.
    if (util.hasSymlinkComponentAbs(io, root_abs)) {
        diag("boris-content-audit: refused: root path contains a symlink component\n", .{});
        return @backingInt(ExitCode.io_error);
    }
    if (util.hasSymlinkComponentAbs(io, out_abs)) {
        diag("boris-content-audit: refused: output path contains a symlink component\n", .{});
        return @backingInt(ExitCode.io_error);
    }
    const filesystem_overlap = util.pathsOverlapFilesystem(io, gpa, content_abs, out_abs) catch |err| {
        diag("boris-content-audit: could not prove output/content path separation: {s}\n", .{@errorName(err)});
        return @backingInt(ExitCode.io_error);
    };
    if (filesystem_overlap) {
        diag("boris-content-audit: refused: output dir overlaps the content root\n", .{});
        return @backingInt(ExitCode.io_error);
    }

    if (options.mode == .generic) return runGeneric(io, gpa, &options, out_dir, out_abs, content_abs, root_abs);

    // Policy.
    var policy_opt: ?policy_mod.Policy = null;
    var policy_digest: []const u8 = "";
    if (options.policy_path) |p| {
        const bytes = output.readAuxInputAlloc(io, std.Io.Dir.cwd(), p, gpa, util.max_policy_bytes) catch |err| {
            diag("boris-content-audit: could not read policy file '{s}': {s}\n", .{ p, @errorName(err) });
            return @backingInt(if (err == error.OutOfMemory) ExitCode.io_error else ExitCode.contract);
        };
        policy_opt = policy_mod.parse(gpa, bytes) catch |err| {
            diag("boris-content-audit: malformed policy '{s}': {s}\n", .{ p, @errorName(err) });
            return @backingInt(ExitCode.contract);
        };
        policy_digest = util.sha256Hex(gpa, bytes) catch |err| {
            diag("boris-content-audit: policy digest failed: {s}\n", .{@errorName(err)});
            return @backingInt(ExitCode.io_error);
        };
    }

    // Previous report.
    var previous_bytes: ?[]const u8 = null;
    if (options.previous_report_path) |p| {
        previous_bytes = output.readAuxInputAlloc(io, std.Io.Dir.cwd(), p, gpa, util.max_previous_report_bytes) catch |err| {
            diag("boris-content-audit: could not read previous report '{s}': {s}\n", .{ p, @errorName(err) });
            return @backingInt(if (err == error.OutOfMemory) ExitCode.io_error else ExitCode.contract);
        };
    }

    var root_dir = util.openDirNoFollow(io, std.Io.Dir.cwd(), root_abs, .{}) catch {
        diag("boris-content-audit: cannot open --root '{s}'\n", .{options.root_dir});
        return @backingInt(ExitCode.io_error);
    };
    defer root_dir.close(io);

    var audit = audit_mod.run(io, gpa, root_dir, .{
        .root_dir = options.root_dir,
        .content_root = options.content_root,
        .out_dir = out_dir,
        .content_root_abs = content_abs,
        .out_abs = out_abs,
        .policy = policy_opt,
        .policy_digest = policy_digest,
        .source_revision = options.source_revision,
        .page_family = options.page_family,
        .quiet = options.quiet,
    }) catch |err| {
        diag("boris-content-audit: audit failed: {s}\n", .{@errorName(err)});
        return switch (err) {
            error.ContentRootMissing, error.ContentRootSymlink, error.OutputPathSymlink, error.OutputInsideContentRoot, error.ContentRootInsideOutput, error.UnreadableContent => @backingInt(ExitCode.io_error),
            error.OutOfMemory => @backingInt(ExitCode.io_error),
        };
    };

    // Delta comparison. The parse is leaky so the `record_id`/`from`/`to`/
    // `previous_policy_digest` strings `compareDelta` retains into the audit
    // live in the process arena for the run's lifetime instead of pointing
    // into a tree that a `defer parsed.deinit()` would free.
    if (previous_bytes) |prev| {
        const parser_input = util.encodeJsonSurrogateescapeInput(gpa, prev) catch |err| {
            if (err == error.JsonNestingTooDeep) {
                diag("boris-content-audit: previous report exceeds the maximum JSON container depth\n", .{});
                return @backingInt(ExitCode.contract);
            }
            diag("boris-content-audit: out of memory decoding previous report\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        var prev_root = std.json.parseFromSliceLeaky(std.json.Value, gpa, parser_input, .{}) catch {
            diag("boris-content-audit: previous report is not valid JSON\n", .{});
            return @backingInt(ExitCode.contract);
        };
        util.decodeJsonSurrogateescapeStrings(gpa, &prev_root) catch {
            diag("boris-content-audit: out of memory decoding previous report\n", .{});
            return @backingInt(ExitCode.io_error);
        };
        audit_mod.compareDelta(&audit, gpa, prev_root, options.collections) catch |err| {
            diag("boris-content-audit: previous report incompatible: {s}\n", .{@errorName(err)});
            return @backingInt(ExitCode.contract);
        };
    }

    const final_path = out_abs;
    var stage = Stage.open(io, gpa, out_abs) orelse return @backingInt(ExitCode.io_error);
    defer stage.close(io);
    const stage_dir = stage.dir;

    // Reproduction command.
    const repro = buildRepro(gpa, &options) catch |err| {
        diag("boris-content-audit: repro build failed: {s}\n", .{@errorName(err)});
        stage.discard(io);
        return @backingInt(ExitCode.io_error);
    };

    if (options.format.includeJson()) {
        const json = report_json.emit(gpa, &audit, &.{ .collections = options.collections }) catch |err| {
            diag("boris-content-audit: json emit failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
        defer gpa.free(json);
        output.writeBytes(io, stage_dir, "report.json", json) catch |err| {
            diag("boris-content-audit: report.json write failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };

        // Schema v2 is emitted side-by-side so report.json remains the
        // byte-stable v1 compatibility contract for existing consumers.
        const json_v2 = report_json.emit(gpa, &audit, &.{ .collections = options.collections, .schema = .v2 }) catch |err| {
            diag("boris-content-audit: json v2 emit failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
        defer gpa.free(json_v2);
        output.writeBytes(io, stage_dir, "report.v2.json", json_v2) catch |err| {
            diag("boris-content-audit: report.v2.json write failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
    }
    if (options.format.includeMarkdown()) {
        const md = report_md.emit(gpa, &audit, &.{ .collections = options.collections, .reproduction = repro }) catch |err| {
            diag("boris-content-audit: md emit failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
        defer gpa.free(md);
        output.writeBytes(io, stage_dir, "REPORT.md", md) catch |err| {
            diag("boris-content-audit: REPORT.md write failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
    }
    if (options.format.includeHtml()) {
        stage_dir.createDirPath(io, "site") catch |err| {
            diag("boris-content-audit: site dir create failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
        var site_dir = stage_dir.openDir(io, "site", .{}) catch |err| {
            diag("boris-content-audit: site dir open failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
        defer site_dir.close(io);
        report_html.emitAll(gpa, &audit, &.{ .collections = options.collections }, site_dir, io) catch |err| {
            diag("boris-content-audit: html emit failed: {s}\n", .{@errorName(err)});
            stage.discard(io);
            return @backingInt(ExitCode.io_error);
        };
    }

    if (!stage.publish(io, out_dir)) return @backingInt(ExitCode.io_error);

    // Findings.
    const findings = countFindings(&audit, options.collections);
    const exit_code: ExitCode = switch (options.fail_on) {
        .none => .success,
        .structural => if (findings.structural > 0) .findings else .success,
        .policy => if (findings.structural > 0 or findings.policy > 0) .findings else .success,
    };

    if (!options.quiet) {
        // List only the report files actually emitted for the selected
        // format: a json-only run must not claim REPORT.md or site/.
        if (buildSummaryList(gpa, final_path, options.format)) |artifacts| {
            defer gpa.free(artifacts);
            diag(
                "boris-content-audit: wrote {s} · {d} source records, {d} poetry records, {d} exceptions, exit {d}\n",
                .{ artifacts, findings.source_count, findings.poetry_count, findings.exceptions, @backingInt(exit_code) },
            );
        } else |_| {
            // The report has already been published successfully. A summary
            // allocation failure must not rewrite that fact into an I/O
            // failure after the output contract was satisfied.
            diag(
                "boris-content-audit: wrote {s} · {d} source records, {d} poetry records, {d} exceptions, exit {d}\n",
                .{ final_path, findings.source_count, findings.poetry_count, findings.exceptions, @backingInt(exit_code) },
            );
        }
    }
    return @backingInt(exit_code);
}

/// A staged output tree. The output parent is pinned by a descriptor opened
/// without following any symlink component, and every later stage/backup/final
/// operation is a single-name operation relative to it.
const Stage = struct {
    parent: std.Io.Dir,
    dir: std.Io.Dir,
    final_name: []const u8,
    stage_name: []const u8,
    backup_name: []const u8,

    /// Validate ownership, create the stage, and write the ownership marker
    /// first (its exact content is validated on later runs). Null after a
    /// reported failure (exit 3).
    fn open(io: std.Io, gpa: std.mem.Allocator, out_abs: []const u8) ?Stage {
        const out_parent_path = std.fs.path.dirname(out_abs) orelse "/";
        const final_name = std.fs.path.basename(out_abs);
        const stage_name = std.fmt.allocPrint(gpa, "{s}{s}", .{ final_name, util.stage_suffix }) catch {
            diag("boris-content-audit: out of memory building stage path\n", .{});
            return null;
        };
        const backup_name = std.fmt.allocPrint(gpa, "{s}{s}", .{ final_name, util.backup_suffix }) catch {
            diag("boris-content-audit: out of memory building backup path\n", .{});
            return null;
        };
        std.Io.Dir.cwd().createDirPath(io, out_parent_path) catch |err| {
            diag("boris-content-audit: cannot create output parent: {s}\n", .{@errorName(err)});
            return null;
        };
        var parent = util.openDirNoFollow(io, std.Io.Dir.cwd(), out_parent_path, .{}) catch |err| {
            diag("boris-content-audit: refused: cannot open output parent without following symlinks: {s}\n", .{@errorName(err)});
            return null;
        };
        output.prepareOwnedStage(io, parent, final_name, stage_name) catch |err| {
            diag("boris-content-audit: output ownership refusal: {s}\n", .{@errorName(err)});
            parent.close(io);
            return null;
        };
        var dir = parent.openDir(io, stage_name, .{ .follow_symlinks = false }) catch |err| {
            diag("boris-content-audit: cannot open stage dir: {s}\n", .{@errorName(err)});
            output.cleanupPath(io, parent, stage_name);
            parent.close(io);
            return null;
        };
        output.writeBytes(io, dir, util.output_owner_marker, util.output_owner_marker_content) catch |err| {
            diag("boris-content-audit: marker write failed: {s}\n", .{@errorName(err)});
            output.cleanupPath(io, parent, stage_name);
            dir.close(io);
            parent.close(io);
            return null;
        };
        return .{ .parent = parent, .dir = dir, .final_name = final_name, .stage_name = stage_name, .backup_name = backup_name };
    }

    /// Remove the stage after a failed emit.
    fn discard(self: *const Stage, io: std.Io) void {
        output.cleanupPath(io, self.parent, self.stage_name);
    }

    /// Atomically replace the output with the stage. False after a reported
    /// failure (exit 3).
    fn publish(self: *const Stage, io: std.Io, out_dir: []const u8) bool {
        output.publishOwnedStage(io, self.parent, self.final_name, self.stage_name, self.backup_name) catch |err| {
            if (err == error.BackupRestoreFailed) {
                diag("boris-content-audit: publish failed: {s} — the previous report was not restored; it remains recoverable at {s}{s} (do not delete it by hand)\n", .{ @errorName(err), out_dir, util.backup_suffix });
            } else if (err == error.RefuseUnownedBackup) {
                diag("boris-content-audit: publish refused: the backup path {s}{s} is not a boris-content-audit backup (no valid ownership marker); it was left untouched\n", .{ out_dir, util.backup_suffix });
            } else {
                diag("boris-content-audit: publish failed: {s}\n", .{@errorName(err)});
            }
            self.discard(io);
            return false;
        };
        return true;
    }

    fn close(self: *Stage, io: std.Io) void {
        self.dir.close(io);
        self.parent.close(io);
    }
};

/// Generic mode: load and validate the rule pack (exit 4 on rejection), read
/// the corpus through the source catalog, run the selected native modules
/// over shared indexes, and publish `findings.v1.json` through the same
/// owned-stage machinery as poetry reports. Blocking intent never changes
/// the exit status; consumers enforce it.
fn runGeneric(io: std.Io, run_gpa: std.mem.Allocator, options: *const cli.Options, out_dir: []const u8, out_abs: []const u8, content_abs: []const u8, root_abs: []const u8) u8 {
    // With --run-cost every allocation is counted per phase; otherwise the
    // run allocator is used as is.
    var counter: run_cost.Counter = .{ .child = run_gpa };
    const gpa = if (options.run_cost) counter.allocator() else run_gpa;
    var rec: run_cost.Recorder = if (options.run_cost) .init(io, run_gpa) else .{};
    if (options.run_cost) rec.counter = &counter;
    const rules_path = options.rules_path.?;
    var mark = rec.begin();
    const bytes = output.readAuxInputAlloc(io, std.Io.Dir.cwd(), rules_path, gpa, rulepack.max_pack_bytes) catch |err| {
        diag("boris-content-audit: could not read rule pack '{s}': {s}\n", .{ rules_path, @errorName(err) });
        return @backingInt(if (err == error.OutOfMemory) ExitCode.io_error else ExitCode.contract);
    };
    var pack_diag: rulepack.Diagnostic = .{};
    const pack = rulepack.parse(gpa, bytes, &pack_diag) catch |err| switch (err) {
        error.OutOfMemory => {
            diag("boris-content-audit: out of memory parsing rule pack\n", .{});
            return @backingInt(ExitCode.io_error);
        },
        error.InvalidRulePack => {
            diag("boris-content-audit: malformed rule pack '{s}': {s}\n", .{ rules_path, pack_diag.render(gpa) catch pack_diag.path });
            return @backingInt(ExitCode.contract);
        },
    };

    // The previous findings are read and checked before the audit runs, so
    // an incompatible input never costs a corpus read, and before publish,
    // so --previous-findings may name the findings this run replaces.
    rec.end(mark, "input", "rule_pack") catch {};
    var previous: ?baseline_mod.Previous = null;
    if (options.previous_findings_path) |p| {
        mark = rec.begin();
        defer rec.end(mark, "input", "previous_findings") catch {};
        const prev_bytes = output.readAuxInputAlloc(io, std.Io.Dir.cwd(), p, gpa, baseline_mod.max_previous_bytes) catch |err| {
            diag("boris-content-audit: could not read previous findings '{s}': {s}\n", .{ p, @errorName(err) });
            return @backingInt(if (err == error.OutOfMemory) ExitCode.io_error else ExitCode.contract);
        };
        var prev_diag: baseline_mod.Diagnostic = .{};
        previous = baseline_mod.parsePrevious(gpa, prev_bytes, .{ .content_root = options.content_root, .pack_id = pack.pack_id }, &prev_diag) catch |err| switch (err) {
            error.OutOfMemory => {
                diag("boris-content-audit: out of memory reading previous findings\n", .{});
                return @backingInt(ExitCode.io_error);
            },
            error.IncompatibleInput => {
                diag("boris-content-audit: incompatible previous findings '{s}': {s}\n", .{ p, prev_diag.render(gpa) catch prev_diag.path });
                return @backingInt(ExitCode.contract);
            },
        };
    }

    var scan: ?scan_conformance.Scan = null;
    if (options.scan_model_path) |p| {
        mark = rec.begin();
        defer rec.end(mark, "input", "scan_model") catch {};
        const scan_bytes = output.readAuxInputAlloc(io, std.Io.Dir.cwd(), p, gpa, scan_conformance.max_scan_bytes) catch |err| {
            diag("boris-content-audit: could not read scan model '{s}': {s}\n", .{ p, @errorName(err) });
            return @backingInt(if (err == error.OutOfMemory) ExitCode.io_error else ExitCode.contract);
        };
        var scan_diag: baseline_mod.Diagnostic = .{};
        scan = scan_conformance.parse(gpa, scan_bytes, options.content_root, &scan_diag) catch |err| switch (err) {
            error.OutOfMemory => {
                diag("boris-content-audit: out of memory reading scan model\n", .{});
                return @backingInt(ExitCode.io_error);
            },
            error.IncompatibleInput => {
                diag("boris-content-audit: incompatible scan model '{s}': {s}\n", .{ p, scan_diag.render(gpa) catch scan_diag.path });
                return @backingInt(ExitCode.contract);
            },
        };
    }

    var root_dir = util.openDirNoFollow(io, std.Io.Dir.cwd(), root_abs, .{}) catch {
        diag("boris-content-audit: cannot open --root '{s}'\n", .{options.root_dir});
        return @backingInt(ExitCode.io_error);
    };
    defer root_dir.close(io);
    mark = rec.begin();
    const cat = catalog.load(io, gpa, root_dir, .{
        .content_root = options.content_root,
        .content_root_abs = content_abs,
        .out_abs = out_abs,
    }) catch |err| {
        diag("boris-content-audit: audit failed: {s}\n", .{@errorName(err)});
        return @backingInt(ExitCode.io_error);
    };
    rec.end(mark, "catalog", "load") catch {};
    const result = modules.runRecorded(gpa, &cat, &pack, &rec) catch |err| {
        diag("boris-content-audit: audit failed: {s}\n", .{@errorName(err)});
        return @backingInt(ExitCode.io_error);
    };
    mark = rec.begin();
    const ids = findings_v1.identify(gpa, &cat, &pack, &result) catch {
        diag("boris-content-audit: out of memory identifying findings\n", .{});
        return @backingInt(ExitCode.io_error);
    };
    // The run arena retains obsolete buffers as the document grows.
    var buffer_counter: run_cost.Counter = .{ .child = std.heap.page_allocator };
    const buffer_allocator = if (options.run_cost) buffer_counter.allocator() else std.heap.page_allocator;
    const findings_json = emit: {
        const invocation = buildGenericRepro(gpa, options, false) catch break :emit null;
        break :emit findings_v1.emit(gpa, buffer_allocator, &cat, &pack, &result, ids, .{
            .content_root = options.content_root,
            .source_revision = options.source_revision,
            .invocation = invocation,
        }) catch null;
    } orelse {
        diag("boris-content-audit: out of memory building {s}\n", .{findings_v1.file_name});
        return @backingInt(ExitCode.io_error);
    };
    defer buffer_allocator.free(findings_json);
    counter.requested += buffer_counter.requested;
    rec.end(mark, "emit", findings_v1.file_name) catch {};
    mark = rec.begin();
    var comparison: ?baseline_mod.Comparison = null;
    const baseline_json: ?[]const u8 = if (previous) |*prev| emit: {
        comparison = baseline_mod.compare(gpa, &pack, &result, ids, prev) catch break :emit null;
        break :emit baseline_mod.emit(gpa, &pack, &result, prev, &comparison.?, .{
            .catalog_digest = findings_v1.catalogDigest(gpa, &cat) catch break :emit null,
            .content_digest = findings_v1.contentDigest(gpa, &cat) catch break :emit null,
            .revision = options.source_revision,
            .invocation = buildGenericRepro(gpa, options, true) catch break :emit null,
        }) catch null;
    } orelse {
        diag("boris-content-audit: out of memory building {s}\n", .{baseline_mod.file_name});
        return @backingInt(ExitCode.io_error);
    } else null;
    if (baseline_json != null) rec.end(mark, "emit", baseline_mod.file_name) catch {};
    mark = rec.begin();
    var conformance: ?scan_conformance.Result = null;
    const conformance_json: ?[]const u8 = if (scan) |*s| emit: {
        conformance = scan_conformance.compare(gpa, &cat, s) catch break :emit null;
        break :emit scan_conformance.emit(gpa, &cat, s, &conformance.?) catch null;
    } orelse {
        diag("boris-content-audit: out of memory building {s}\n", .{scan_conformance.file_name});
        return @backingInt(ExitCode.io_error);
    } else null;
    if (conformance_json != null) rec.end(mark, "emit", scan_conformance.file_name) catch {};
    const run_cost_json: ?[]const u8 = if (options.run_cost) emit: {
        var total: u64 = 0;
        var inspected: u64 = 0;
        var source_bytes: u64 = 0;
        for (result.rules) |r| total += r.findings.len;
        for (cat.entries) |e| {
            inspected += @intFromBool(e.status == .inspectable);
            source_bytes += e.bytes.len;
        }
        break :emit run_cost.emit(gpa, &rec, .{
            .sources = cat.entries.len,
            .inspected = inspected,
            .source_bytes = source_bytes,
            .rules = pack.rules.len,
            .findings = total,
            .previous_findings = if (previous) |p| p.findings.len else null,
        }, indexes_mod.uses(run_gpa, pack.rules, &result.indexes) catch &.{}) catch {
            diag("boris-content-audit: out of memory building {s}\n", .{run_cost.file_name});
            return @backingInt(ExitCode.io_error);
        };
    } else null;

    var stage = Stage.open(io, gpa, out_abs) orelse return @backingInt(ExitCode.io_error);
    defer stage.close(io);
    output.writeBytes(io, stage.dir, findings_v1.file_name, findings_json) catch |err| {
        diag("boris-content-audit: {s} write failed: {s}\n", .{ findings_v1.file_name, @errorName(err) });
        stage.discard(io);
        return @backingInt(ExitCode.io_error);
    };
    if (baseline_json) |bytes_out| output.writeBytes(io, stage.dir, baseline_mod.file_name, bytes_out) catch |err| {
        diag("boris-content-audit: {s} write failed: {s}\n", .{ baseline_mod.file_name, @errorName(err) });
        stage.discard(io);
        return @backingInt(ExitCode.io_error);
    };
    if (conformance_json) |bytes_out| output.writeBytes(io, stage.dir, scan_conformance.file_name, bytes_out) catch |err| {
        diag("boris-content-audit: {s} write failed: {s}\n", .{ scan_conformance.file_name, @errorName(err) });
        stage.discard(io);
        return @backingInt(ExitCode.io_error);
    };
    if (run_cost_json) |bytes_out| output.writeBytes(io, stage.dir, run_cost.file_name, bytes_out) catch |err| {
        diag("boris-content-audit: {s} write failed: {s}\n", .{ run_cost.file_name, @errorName(err) });
        stage.discard(io);
        return @backingInt(ExitCode.io_error);
    };
    if (!stage.publish(io, out_dir)) return @backingInt(ExitCode.io_error);

    if (!options.quiet) {
        var inspected: usize = 0;
        for (cat.entries) |e| inspected += @intFromBool(e.status == .inspectable);
        var total: usize = 0;
        var blocking: usize = 0;
        for (pack.rules, result.rules) |rule, r| {
            total += r.findings.len;
            if (rule.blocking) blocking += r.findings.len;
        }
        diag("boris-content-audit: wrote {s}/{s} · {d} of {d} sources inspected, {d} rules, {d} findings ({d} with blocking intent), exit 0\n", .{ out_abs, findings_v1.file_name, inspected, cat.entries.len, pack.rules.len, total, blocking });
        if (comparison) |c| diag("boris-content-audit: wrote {s}/{s} · {d} introduced, {d} unchanged, {d} evidence changed, {d} no longer observed, {d} not comparable\n", .{
            out_abs,                                                                                                                                    baseline_mod.file_name,
            c.counts.get(.introduced),                                                                                                                  c.counts.get(.unchanged),
            c.counts.get(.evidence_changed),                                                                                                            c.counts.get(.no_longer_observed),
            c.entries.len - c.counts.get(.introduced) - c.counts.get(.unchanged) - c.counts.get(.evidence_changed) - c.counts.get(.no_longer_observed),
        });
        if (conformance) |c| diag("boris-content-audit: wrote {s}/{s} · {d} differences from boris scan\n", .{ out_abs, scan_conformance.file_name, c.differences.len });
    }
    return @backingInt(ExitCode.success);
}

/// Host-independent reproduction command for findings.v1.json, built with
/// the same placeholder and quoting rules as the poetry REPORT.md command.
/// `with_previous` names the previous findings: only baseline.v1.json
/// depends on them, so findings.v1.json bytes do not.
fn buildGenericRepro(gpa: std.mem.Allocator, options: *const cli.Options, with_previous: bool) ![]u8 {
    var repro: std.ArrayList(u8) = .empty;
    try repro.appendSlice(gpa, "boris-content-audit --mode=generic --root=<project-root> --content-root=");
    try appendShellQuotedDisplayValue(&repro, gpa, options.content_root);
    try repro.appendSlice(gpa, " --rules=<rule-pack> --out=<output-dir>");
    if (with_previous) try repro.appendSlice(gpa, " --previous-findings=<previous-findings>");
    if (options.source_revision) |r| {
        try repro.appendSlice(gpa, " --revision=");
        try appendShellQuotedDisplayValue(&repro, gpa, r);
    }
    return repro.toOwnedSlice(gpa);
}

/// The "wrote ..." summary lists only the report artifacts the selected
/// format actually emits (report.json plus report.v2.json / REPORT.md / site/).
fn buildSummaryList(gpa: std.mem.Allocator, final_path: []const u8, format: cli.Format) ![]u8 {
    var artifacts: std.ArrayList(u8) = .empty;
    errdefer artifacts.deinit(gpa);
    var first = true;
    if (format.includeJson()) {
        if (!first) try artifacts.appendSlice(gpa, ", ");
        try artifacts.print(gpa, "{s}/report.json, {s}/report.v2.json", .{ final_path, final_path });
        first = false;
    }
    if (format.includeMarkdown()) {
        if (!first) try artifacts.appendSlice(gpa, ", ");
        try artifacts.print(gpa, "{s}/REPORT.md", .{final_path});
        first = false;
    }
    if (format.includeHtml()) {
        if (!first) try artifacts.appendSlice(gpa, ", ");
        try artifacts.print(gpa, "{s}/site/", .{final_path});
        first = false;
    }
    return try artifacts.toOwnedSlice(gpa);
}

/// Shell-quote the reversible display encoding of a caller-controlled value
/// for REPORT.md. The displayed command therefore remains strict UTF-8 even
/// when an argument contains non-UTF-8 bytes; decoding the documented `\u`
/// byte escapes after shell dequoting recovers the original argument bytes.
fn appendShellQuotedDisplayValue(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    var displayed: std.ArrayList(u8) = .empty;
    defer displayed.deinit(gpa);
    try util.appendUtf8Display(&displayed, gpa, s);
    try util.appendShellQuoted(buf, gpa, displayed.items);
}

fn buildRepro(gpa: std.mem.Allocator, options: *const cli.Options) ![]u8 {
    // The reproduction command never echoes absolute host paths: --root,
    // --policy, and --out render as stable placeholders so the report tree is
    // byte-identical across hosts and output dirs. Every caller-controlled
    // value that survives (content root, explicit revision, collection
    // filters, format, fail-on) is first rendered with the reversible display
    // encoding and then shell-quoted so it stays one shell argument even when
    // the displayed value contains spaces, quotes, or shell metacharacters;
    // plain values without escapes stay byte-identical.
    var repro: std.ArrayList(u8) = .empty;
    errdefer repro.deinit(gpa);
    try repro.appendSlice(gpa, "boris-content-audit --mode=poetry --root=<project-root>");
    try repro.appendSlice(gpa, " --content-root=");
    try appendShellQuotedDisplayValue(&repro, gpa, options.content_root);
    if (options.policy_path != null) try repro.appendSlice(gpa, " --policy=<policy-file>");
    if (options.previous_report_path != null) try repro.appendSlice(gpa, " --previous-report=<previous-report>");
    try repro.appendSlice(gpa, " --out=<output-dir>");
    if (options.source_revision) |r| {
        try repro.appendSlice(gpa, " --revision=");
        try appendShellQuotedDisplayValue(&repro, gpa, r);
    }
    for (options.collections) |c| {
        try repro.appendSlice(gpa, " --collection=");
        try appendShellQuotedDisplayValue(&repro, gpa, c);
    }
    if (options.format != .all) {
        try repro.appendSlice(gpa, " --format=");
        try util.appendShellQuoted(&repro, gpa, options.format.cliName());
    }
    switch (options.page_family) {
        .markdown => {},
        .textile => try repro.appendSlice(gpa, " --textile"),
        .cooklang => try repro.appendSlice(gpa, " --cooklang"),
    }
    if (options.fail_on != .structural) {
        try repro.appendSlice(gpa, " --fail-on=");
        try util.appendShellQuoted(&repro, gpa, options.fail_on.cliName());
    }
    return try repro.toOwnedSlice(gpa);
}

const Findings = struct {
    structural: usize,
    policy: usize,
    source_count: usize,
    poetry_count: usize,
    exceptions: usize,
};

fn countFindings(audit: *const audit_mod.Audit, collections: []const []const u8) Findings {
    var f: Findings = .{ .structural = 0, .policy = 0, .source_count = 0, .poetry_count = 0, .exceptions = 0 };
    // Every counter follows the same collection scope as report.json: the
    // selected source collections plus their mapped poetry (never a physical
    // poetry-collection filter).
    for (audit.exceptions) |e| {
        if (!audit_mod.exceptionInScope(audit, &e, collections)) continue;
        f.exceptions += 1;
        if (e.severity != .structural) continue;
        f.structural += 1;
    }
    var missing_pairs: usize = 0;
    var empty_records: usize = 0;
    var placeholder_records: usize = 0;
    var orphan_records: usize = 0;
    for (audit.records) |*rec| {
        if (!audit_mod.recordInScope(audit, rec, collections)) continue;
        switch (rec.kind) {
            .source => {
                f.source_count += 1;
                for (rec.coverage_classes) |c| {
                    if (c == .missing) missing_pairs += 1;
                }
            },
            .poetry => {
                f.poetry_count += 1;
                if (rec.alignment == .orphan) orphan_records += 1;
                if (rec.excluded) continue; // excluded records are not policy findings
                if (rec.verse) |v| {
                    if (v.complete_count == 0 and v.malformed_count == 0) {
                        empty_records += 1;
                    } else if (v.complete_count > 0 and v.substantive_count == 0) {
                        placeholder_records += 1;
                    }
                }
            },
            .other => {},
        }
    }
    f.policy = missing_pairs + empty_records + placeholder_records + orphan_records;
    return f;
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

test {
    _ = @import("compat.zig");
    _ = @import("rulepack.zig");
    _ = @import("inspect.zig");
    _ = @import("catalog.zig");
    _ = @import("indexes.zig");
    _ = @import("modules.zig");
    _ = @import("findings.zig");
    _ = @import("populations.zig");
    _ = @import("json_writer.zig");
    _ = @import("baseline.zig");
    _ = @import("run_cost.zig");
    _ = @import("scan_conformance.zig");
}

fn tmpPath(a: std.mem.Allocator, tmp: std.testing.TmpDir, suffix: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, suffix });
}

/// Run the full CLI pipeline against a temp tree (root/content structure).
fn runAudit(io: std.Io, a: std.mem.Allocator, root: []const u8, policy: []const u8, out: []const u8, previous: ?[]const u8, extra: []const []const u8) !u8 {
    var args: std.ArrayList([]const u8) = .empty;
    errdefer args.deinit(a);
    try args.appendSlice(a, &.{ "boris-content-audit", "--mode=poetry", "--content-root=content", "--quiet" });
    try args.append(a, try std.fmt.allocPrint(a, "--root={s}", .{root}));
    try args.append(a, try std.fmt.allocPrint(a, "--policy={s}", .{policy}));
    try args.append(a, try std.fmt.allocPrint(a, "--out={s}", .{out}));
    if (previous) |p| try args.append(a, try std.fmt.allocPrint(a, "--previous-report={s}", .{p}));
    for (extra) |e| try args.append(a, e);
    return runTool(io, a, args.items);
}

fn makeTree(io: std.Io, a: std.mem.Allocator, root: []const u8, files: []const struct { path: []const u8, data: []const u8 }) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, root);
    for (files) |f| {
        const full = try std.fmt.allocPrint(a, "{s}/{s}", .{ root, f.path });
        if (std.fs.path.dirname(full)) |parent| try cwd.createDirPath(io, parent);
        try cwd.writeFile(io, .{ .sub_path = full, .data = f.data });
    }
}

fn hashTree(io: std.Io, a: std.mem.Allocator, root: []const u8, files: []const []const u8) ![][]const u8 {
    var hashes: std.ArrayList([]const u8) = .empty;
    for (files) |rel| {
        try hashes.append(a, try output.hashFile(io, a, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ root, rel })));
    }
    return try hashes.toOwnedSlice(a);
}

test "path normalization resolves parent segments and root overlap is inclusive" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try std.testing.expectEqualStrings("/repo", try normalizeAbs(a, "/repo/tool", ".."));
    try std.testing.expectEqualStrings("/repo/audit", try normalizeAbs(a, "/repo/tool", "../audit"));
    try std.testing.expectEqualStrings("/repo/content", try normalizeAbs(a, "/repo", "nested/../content"));
    try std.testing.expect(pathsOverlap("/", "/"));
    try std.testing.expect(pathsOverlap("/content", "/"));
    try std.testing.expect(!pathsOverlap("/library", "/lib"));
}

test "aliased root and forged output marker cannot replace content" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const real_root = try tmpPath(a, tmp, "real");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{real_root});
    try makeTree(io, a, content, &.{
        .{ .path = "posts/keep.md", .data = "# keep me\n" },
    });
    // The public ownership bytes are committable. Their presence must never be
    // enough to make a source directory replaceable through an aliased root.
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ content, util.output_owner_marker }),
        .data = util.output_owner_marker_content,
    });
    const alias_root = try tmpPath(a, tmp, "alias");
    try std.Io.Dir.cwd().symLink(io, "real", alias_root, .{ .is_directory = true });
    const policy_path = try writePolicyJson(io, a, real_root, bare_policy);

    const code = try runAudit(io, a, alias_root, policy_path, content, null, &.{});
    try std.testing.expectEqual(@as(u8, 3), code);
    const kept = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/posts/keep.md", .{content}), a);
    try std.testing.expectEqualStrings("# keep me\n", kept);
}

test "case-aliased output inside content is refused by filesystem identity" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const real_root = try tmpPath(a, tmp, "RealRoot");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{real_root});
    try makeTree(io, a, content, &.{
        .{ .path = "report.json", .data = "precious source bytes\n" },
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ content, util.output_owner_marker }),
        .data = util.output_owner_marker_content,
    });

    // Most macOS APFS volumes are case-insensitive; Linux CI filesystems are
    // normally case-sensitive, in which case there is no case alias to test.
    const aliased_root = try tmpPath(a, tmp, "realroot");
    _ = std.Io.Dir.cwd().statFile(io, aliased_root, .{}) catch return;
    const policy_path = try writePolicyJson(io, a, real_root, bare_policy);
    const code = try runAudit(io, a, aliased_root, policy_path, content, null, &.{});
    try std.testing.expectEqual(@as(u8, 3), code);
    const kept = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{content}), a);
    try std.testing.expectEqualStrings("precious source bytes\n", kept);
}

const full_policy =
    \\{
    \\  "schema_version": 1,
    \\  "eligible_collections": { "lorelog": ["haiku", "limerick", "aphorism"] },
    \\  "poetry_collections": { "haikus": "haiku", "limericks": "limerick", "aphorisms": "aphorism" },
    \\  "excluded_statuses": ["draft"],
    \\  "excluded_ids": ["lorelog/EXCL"],
    \\  "placeholder": { "exact_lines": ["Awaiting context"], "title_prefixes": ["Stub:"], "case_sensitive": false },
    \\  "density_bands": { "haiku": [1], "limerick": [1], "aphorism": [1] },
    \\  "exact_mappings": {
    \\    "haikus/HAI-100": "lorelog/LLG-100",
    \\    "haikus/HAI-101": "lorelog/LLG-101",
    \\    "haikus/HAI-102": "lorelog/LLG-102",
    \\    "haikus/HAI-MAL": "lorelog/LLG-103",
    \\    "limericks/LIM-100": "lorelog/LLG-100",
    \\    "aphorisms/APH-100": "lorelog/LLG-100"
    \\  }
    \\}
;

fn writeFixturePolicy(io: std.Io, a: std.mem.Allocator, dir: []const u8) ![]const u8 {
    return writePolicyJson(io, a, dir, full_policy);
}

fn writePolicyJson(io: std.Io, a: std.mem.Allocator, dir: []const u8, json: []const u8) ![]const u8 {
    const p = try std.fmt.allocPrint(a, "{s}/policy.json", .{dir});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = json });
    return p;
}

/// Policy whose exact_mappings cover only records present in the small
/// runAudit trees (lorelog/LLG-100 with haiku+limerick+aphorism expected).
/// Stale mapping keys are structural findings, so fixture policies must not
/// name records that are absent from the fixture tree.
const pair_policy =
    \\{
    \\  "schema_version": 1,
    \\  "eligible_collections": { "lorelog": ["haiku", "limerick", "aphorism"] },
    \\  "poetry_collections": { "haikus": "haiku", "limericks": "limerick", "aphorisms": "aphorism" },
    \\  "excluded_statuses": ["draft"],
    \\  "placeholder": { "exact_lines": ["Awaiting context"], "title_prefixes": ["Stub:"], "case_sensitive": false },
    \\  "density_bands": { "haiku": [1], "limerick": [1], "aphorism": [1] },
    \\  "exact_mappings": {
    \\    "haikus/HAI-100": "lorelog/LLG-100",
    \\    "limericks/LIM-100": "lorelog/LLG-100"
    \\  }
    \\}
;

/// Same shape but only the haiku mapping (for trees without a limerick).
const one_policy =
    \\{
    \\  "schema_version": 1,
    \\  "eligible_collections": { "lorelog": ["haiku", "limerick", "aphorism"] },
    \\  "poetry_collections": { "haikus": "haiku", "limericks": "limerick", "aphorisms": "aphorism" },
    \\  "excluded_statuses": ["draft"],
    \\  "placeholder": { "exact_lines": ["Awaiting context"], "title_prefixes": ["Stub:"], "case_sensitive": false },
    \\  "density_bands": { "haiku": [1], "limerick": [1], "aphorism": [1] },
    \\  "exact_mappings": {
    \\    "haikus/HAI-100": "lorelog/LLG-100"
    \\  }
    \\}
;

/// No exact mappings at all (trees that contain no poetry to map).
const bare_policy =
    \\{
    \\  "schema_version": 1,
    \\  "eligible_collections": { "lorelog": ["haiku", "limerick", "aphorism"] },
    \\  "poetry_collections": { "haikus": "haiku", "limericks": "limerick", "aphorisms": "aphorism" },
    \\  "excluded_statuses": ["draft"],
    \\  "placeholder": { "exact_lines": ["Awaiting context"], "title_prefixes": ["Stub:"], "case_sensitive": false },
    \\  "density_bands": { "haiku": [1], "limerick": [1], "aphorism": [1] },
    \\  "exact_mappings": {}
    \\}
;

test "full fixture: coverage classes, mapping, placeholder, empty, orphan, missing target" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "full-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "lorelog/llg-101.md", .data = "---\nid: lorelog/LLG-101\nparent: lorelog\nstatus: published\n---\n# 101\n" },
        .{ .path = "lorelog/llg-102.md", .data = "---\nid: lorelog/LLG-102\nparent: lorelog\nstatus: published\n---\n# 102\n" },
        .{ .path = "lorelog/llg-103.md", .data = "---\nid: lorelog/LLG-103\nparent: lorelog\nstatus: published\n---\n# 103\n" },
        .{ .path = "lorelog/llg-104.md", .data = "---\nid: lorelog/LLG-104\nparent: lorelog\nstatus: draft\n---\n# 104\n" },
        .{ .path = "lorelog/excl.md", .data = "---\nid: lorelog/EXCL\nparent: lorelog\nstatus: published\n---\n# excl\n" },
        .{ .path = "lorelog/noid.md", .data = "---\nparent: lorelog\nstatus: published\n---\n# no id\n" },
        .{ .path = "lorelog/unclosed.md", .data = "---\nid: lorelog/UNCLOSED\nparent: lorelog\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: For 100\n---\n# For 100\n\nline one\nline two\nline three\n\nnext one\nnext two\nnext three\n\nlast one\nlast two\nlast three\n" },
        .{ .path = "haikus/hai-101.md", .data = "---\nid: haikus/HAI-101\nparent: haikus\ntitle: Stub: For 101\n---\n# Stub\n\nAwaiting context\nAwaiting context\nAwaiting context\n" },
        .{ .path = "haikus/hai-102.md", .data = "---\nid: haikus/HAI-102\nparent: haikus\ntitle: For 102\n---\n" },
        .{ .path = "haikus/hai-mal.md", .data = "---\nid: haikus/HAI-MAL\nparent: haikus\ntitle: For 103\n---\n# For 103\n\none\ntwo\nthree\nfour\n" },
        .{ .path = "haikus/hai-orphan.md", .data = "---\nid: haikus/HAI-ORPHAN\nparent: haikus\ntitle: Orphan\n---\n# Orphan\n\nx\ny\nz\n" },
        .{ .path = "haikus/hai-miss.md", .data = "---\nid: haikus/HAI-MISS\nparent: lorelog/LLG-999\ntitle: Missing\n---\n# Missing\n\nx\ny\nz\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: limericks\ntitle: For 100\n---\n# For 100\n\na\na\nb\na\na\n" },
        .{ .path = "aphorisms/aph-100.md", .data = "---\nid: aphorisms/APH-100\nparent: aphorisms\ntitle: For 100\n---\n# For 100\n\nFirst aphorism sentence here.\n\nSecond aphorism sentence here.\n" },
    });

    const policy_path = try writeFixturePolicy(io, a, root);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    var policy = try policy_mod.parse(a, full_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = out_dir,
        .content_root_abs = try std.fmt.allocPrint(a, "{s}/content", .{root}),
        .out_abs = out_dir,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, full_policy),
    });
    _ = &policy;
    _ = policy_path;

    // Alignment
    var mapped: usize = 0;
    var orphan: usize = 0;
    var missing_target: usize = 0;
    var malformed: usize = 0;
    for (audit.records) |rec| {
        switch (rec.alignment orelse continue) {
            .mapped => mapped += 1,
            .orphan => orphan += 1,
            .missing_target => missing_target += 1,
            .malformed_record => malformed += 1,
            else => {},
        }
    }
    try std.testing.expectEqual(mapped, 6); // HAI-100, HAI-101, HAI-102, HAI-MAL, LIM-100, APH-100
    try std.testing.expectEqual(orphan, 1); // HAI-ORPHAN
    try std.testing.expectEqual(missing_target, 1); // HAI-MISS

    // Coverage: LLG-100 all three substantive
    var llg100: ?*const audit_mod.Record = null;
    for (audit.records) |*rec| {
        const rid = rec.id orelse continue;
        if (util.eql(rid, "lorelog/LLG-100")) llg100 = rec;
    }
    try std.testing.expectEqual(@as(usize, 3), llg100.?.coverage_classes.len);
    try std.testing.expect(llg100.?.coverage_classes[0] == .present_substantive);
    try std.testing.expect(llg100.?.coverage_classes[1] == .present_substantive);
    try std.testing.expect(llg100.?.coverage_classes[2] == .present_substantive);

    // LLG-101: placeholder haiku, missing limerick+aphorism
    var llg101: ?*const audit_mod.Record = null;
    for (audit.records) |*rec| {
        const rid = rec.id orelse continue;
        if (util.eql(rid, "lorelog/LLG-101")) llg101 = rec;
    }
    try std.testing.expectEqual(llg101.?.coverage_classes[0], .present_placeholder);
    try std.testing.expectEqual(llg101.?.coverage_classes[1], .missing);
    try std.testing.expectEqual(llg101.?.coverage_classes[2], .missing);

    // LLG-102 empty; LLG-103 malformed-shape haiku
    var llg102: ?*const audit_mod.Record = null;
    var llg103: ?*const audit_mod.Record = null;
    for (audit.records) |*rec| {
        const rid = rec.id orelse continue;
        if (util.eql(rid, "lorelog/LLG-102")) llg102 = rec;
        if (util.eql(rid, "lorelog/LLG-103")) llg103 = rec;
    }
    try std.testing.expectEqual(llg102.?.coverage_classes[0], .present_empty);
    try std.testing.expectEqual(llg103.?.coverage_classes[0], .malformed);

    // Excluded records are not coverage targets.
    var llg104_seen = false;
    for (audit.records) |rec| {
        const rid = rec.id orelse continue;
        if (util.eql(rid, "lorelog/LLG-104")) llg104_seen = rec.excluded;
    }
    try std.testing.expect(llg104_seen);
}

test "byte-identical second run" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "det-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: For 100\n---\n# For 100\n\none\ntwo\nthree\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: limericks\ntitle: L\n---\n# L\n\na\na\nb\na\na\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, pair_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});

    const code1 = try runAudit(io, a, root, policy_path, out1, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code1);
    const code2 = try runAudit(io, a, root, policy_path, out2, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code2);

    const rels = [_][]const u8{ "report.json", "report.v2.json", "REPORT.md", "site/index.html", "site/coverage.html", "site/density.html", "site/alignment.html", "site/exceptions.html", "site/changes.html", "site/audit.css" };
    for (rels) |rel| {
        const b1 = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ out1, rel }), a);
        const b2 = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ out2, rel }), a);
        try std.testing.expectEqualStrings(b1, b2);
    }
}

test "report v2 exposes structured provenance coverage worklist and malformed evidence" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\nstatus: published\n---\n# H\n\none\ntwo\nthree\nfour\n\nfive\nsix\nseven\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku", "limerick"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    try std.testing.expectEqual(@as(i64, 2), v2.value.object.get("schema_version").?.integer);
    try std.testing.expect(v2.value.object.get("tool_version") == null);
    const tool = v2.value.object.get("tool").?.object;
    try std.testing.expectEqualStrings("boris-content-audit", tool.get("id").?.string);
    try std.testing.expectEqualStrings("0.2.0", tool.get("version").?.string);
    try std.testing.expectEqualStrings("boris-content-audit/0.2.0", tool.get("release_id").?.string);
    try std.testing.expectEqualStrings("v2026.11.0", tool.get("boris_grammar_pin").?.string);
    try std.testing.expectEqualStrings("markdown", v2.value.object.get("page_family").?.string);

    const missing = v2.value.object.get("missing_coverage").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), missing.len);
    try std.testing.expectEqualStrings("lorelog/LLG-100", missing[0].object.get("owner").?.string);
    try std.testing.expectEqualStrings("limerick", missing[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("missing", missing[0].object.get("state").?.string);
    try std.testing.expectEqualStrings("lorelog/llg-100.md", missing[0].object.get("source_path").?.string);

    var source: ?std.json.Value = null;
    var poetry: ?std.json.Value = null;
    for (v2.value.object.get("records").?.array.items) |rec| {
        const id = rec.object.get("id").?.string;
        if (util.eql(id, "lorelog/LLG-100")) source = rec;
        if (util.eql(id, "haikus/HAI-100")) poetry = rec;
    }
    const coverage = source.?.object.get("coverage").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), coverage.len);
    try std.testing.expectEqualStrings("haiku", coverage[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("present_substantive", coverage[0].object.get("state").?.string);
    try std.testing.expectEqualStrings("limerick", coverage[1].object.get("type").?.string);
    try std.testing.expectEqualStrings("missing", coverage[1].object.get("state").?.string);

    const malformed = poetry.?.object.get("malformed_unit_details").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), malformed.len);
    try std.testing.expectEqualStrings("haikus/hai-100.md", malformed[0].object.get("source_path").?.string);
    try std.testing.expectEqual(@as(i64, 0), malformed[0].object.get("unit_index").?.integer);
    try std.testing.expectEqual(@as(i64, 8), malformed[0].object.get("start_line").?.integer);
    try std.testing.expectEqual(@as(i64, 11), malformed[0].object.get("end_line").?.integer);
    try std.testing.expectEqual(@as(i64, 3), malformed[0].object.get("expected_shape").?.object.get("lines").?.integer);
    try std.testing.expectEqual(@as(i64, 4), malformed[0].object.get("observed_shape").?.object.get("lines").?.integer);
    try std.testing.expectEqualStrings("one", malformed[0].object.get("excerpt").?.string);

    const v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var v1 = try std.json.parseFromSlice(std.json.Value, a, v1_bytes, .{});
    try std.testing.expectEqual(@as(i64, 1), v1.value.object.get("schema_version").?.integer);
    try std.testing.expectEqualStrings("0.2.0", v1.value.object.get("tool_version").?.string);
    for (v1.value.object.get("records").?.array.items) |rec| {
        if (!util.eql(rec.object.get("id").?.string, "lorelog/LLG-100")) continue;
        try std.testing.expectEqualStrings("haiku:present_substantive,limerick:missing", rec.object.get("coverage").?.string);
    }
}

test "report v2 duplicate coverage exception carries structured participants" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-participants-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-001.md", .data = "---\nid: haikus/HAI-001\nparent: lorelog/LLG-100\nstatus: published\n---\n# H1\n\na\nb\nc\n" },
        .{ .path = "haikus/hai-002.md", .data = "---\nid: haikus/HAI-002\nparent: lorelog/LLG-100\nstatus: published\n---\n# H2\n\nd\ne\nf\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    var duplicate: ?std.json.Value = null;
    for (v2.value.object.get("exceptions").?.array.items) |e| {
        if (util.eql(e.object.get("rule_id").?.string, "duplicate_coverage")) duplicate = e;
    }
    const e = duplicate.?.object;
    try std.testing.expect(e.get("kind") == null);
    try std.testing.expect(e.get("record_id") == null);
    try std.testing.expectEqualStrings("lorelog/LLG-100", e.get("subject").?.string);
    const participants = e.get("participants").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), participants.len);
    try std.testing.expectEqualStrings("owner", participants[0].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/LLG-100", participants[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("poetry", participants[1].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/HAI-001", participants[1].object.get("id").?.string);
    try std.testing.expectEqualStrings("poetry", participants[2].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/HAI-002", participants[2].object.get("id").?.string);
}

test "report v2 duplicate coverage participants disambiguate duplicated canonical ids" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-duplicate-id-participants-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const haiku_a = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# A\n\na\nb\nc\n";
    const haiku_b = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# B\n\nd\ne\nf\n";
    const haiku_c = "---\nid: haikus/H\nparent: owners/B\nstatus: published\n---\n# C\n\ng\nh\ni\n";
    try makeTree(io, a, content, &.{
        .{ .path = "owners/a.md", .data = "---\nid: owners/A\nparent: owners\nstatus: published\n---\n# A\n" },
        .{ .path = "owners/b.md", .data = "---\nid: owners/B\nparent: owners\nstatus: published\n---\n# B\n" },
        .{ .path = "haikus/a.md", .data = haiku_a },
        .{ .path = "haikus/b.md", .data = haiku_b },
        .{ .path = "haikus/c.md", .data = haiku_c },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"owners": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    var duplicate_a: ?std.json.Value = null;
    for (v2.value.object.get("exceptions").?.array.items) |e| {
        if (util.eql(e.object.get("rule_id").?.string, "duplicate_coverage") and util.eql(e.object.get("subject").?.string, "owners/A")) duplicate_a = e;
    }
    const participants = duplicate_a.?.object.get("participants").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), participants.len);
    try std.testing.expectEqualStrings("owner", participants[0].object.get("role").?.string);
    try std.testing.expectEqualStrings("owners/A", participants[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("poetry", participants[1].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/H", participants[1].object.get("id").?.string);
    try std.testing.expectEqualStrings("haikus/a.md", participants[1].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("poetry", participants[2].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/H", participants[2].object.get("id").?.string);
    try std.testing.expectEqualStrings("haikus/b.md", participants[2].object.get("source_path").?.string);
    for (participants) |participant| {
        if (participant.object.get("source_path")) |path| {
            try std.testing.expect(!util.eql(path.string, "haikus/c.md"));
        }
    }

    const html_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "(source <code>haikus/a.md</code>)") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "(source <code>haikus/b.md</code>)") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "(source <code>haikus/c.md</code>)") == null);
}

test "report v2 structural exceptions include duplicate paths targets and configured owners" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-structural-participants-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-a.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# A\n" },
        .{ .path = "lorelog/llg-b.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# B\n" },
        .{ .path = "lorelog/llg-200.md", .data = "---\nid: lorelog/LLG-200\nparent: lorelog\nstatus: published\n---\n# 200\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\nstatus: published\n---\n# H\n\na\nb\nc\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"haikus/GHOST": "lorelog/LLG-200"}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    var duplicate_record: ?std.json.Value = null;
    var ambiguous_parent: ?std.json.Value = null;
    var stale_key: ?std.json.Value = null;
    for (v2.value.object.get("exceptions").?.array.items) |e| {
        const rule = e.object.get("rule_id").?.string;
        const subject = e.object.get("subject").?.string;
        if (util.eql(rule, "duplicate_id") and util.eql(subject, "lorelog/LLG-100")) duplicate_record = e;
        if (util.eql(rule, "ambiguous_mapping") and util.eql(subject, "haikus/HAI-100")) ambiguous_parent = e;
        if (util.eql(rule, "stale_exact_mapping_key")) stale_key = e;
    }

    const duplicate_participants = duplicate_record.?.object.get("participants").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), duplicate_participants.len);
    try std.testing.expectEqualStrings("path", duplicate_participants[0].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/llg-a.md", duplicate_participants[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("path", duplicate_participants[1].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/llg-b.md", duplicate_participants[1].object.get("id").?.string);

    const parent_participants = ambiguous_parent.?.object.get("participants").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), parent_participants.len);
    try std.testing.expectEqualStrings("poetry", parent_participants[0].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/HAI-100", parent_participants[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("target", parent_participants[1].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/LLG-100", parent_participants[1].object.get("id").?.string);
    try std.testing.expectEqualStrings("lorelog/llg-a.md", parent_participants[1].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("target", parent_participants[2].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/LLG-100", parent_participants[2].object.get("id").?.string);
    try std.testing.expectEqualStrings("lorelog/llg-b.md", parent_participants[2].object.get("source_path").?.string);

    const stale_participants = stale_key.?.object.get("participants").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), stale_participants.len);
    try std.testing.expectEqualStrings("poetry", stale_participants[0].object.get("role").?.string);
    try std.testing.expectEqualStrings("haikus/GHOST", stale_participants[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("owner", stale_participants[1].object.get("role").?.string);
    try std.testing.expectEqualStrings("lorelog/LLG-200", stale_participants[1].object.get("id").?.string);
}

test "summary lists exactly the emitted report artifacts per format" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "sum-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: For 100\n---\n# For 100\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writeFixturePolicy(io, a, root);

    // For every format, the summary artifact list and the emitted tree must
    // agree exactly: nothing listed is missing, and nothing emitted is left
    // out (a json-only run must not claim REPORT.md or site/).
    const formats = [_]cli.Format{ .json, .markdown, .html, .all };
    for (formats) |format| {
        const out = try std.fmt.allocPrint(a, "{s}/out-{s}", .{ root, format.cliName() });
        const code = try runAudit(io, a, root, policy_path, out, null, &.{
            try std.fmt.allocPrint(a, "--format={s}", .{format.cliName()}),
            "--fail-on=none",
        });
        try std.testing.expectEqual(@as(u8, 0), code);

        const listed = try buildSummaryList(a, out, format);
        var it = std.mem.splitScalar(u8, listed, ',');
        while (it.next()) |piece| {
            const rel = std.mem.trim(u8, piece, " ");
            _ = try std.Io.Dir.cwd().statFile(io, rel, .{});
        }

        if (!format.includeJson()) {
            try std.testing.expectError(
                error.FileNotFound,
                std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.json", .{out}), .{}),
            );
            try std.testing.expectError(
                error.FileNotFound,
                std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out}), .{}),
            );
        }
        if (!format.includeMarkdown()) {
            try std.testing.expectError(
                error.FileNotFound,
                std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out}), .{}),
            );
        }
        if (!format.includeHtml()) {
            try std.testing.expectError(
                error.FileNotFound,
                std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/site/index.html", .{out}), .{}),
            );
        }
    }
}

test "source tree unchanged after success and after failure" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "mut-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const src_files = [_][]const u8{ "content/lorelog/llg-100.md", "content/haikus/hai-100.md", "content/limericks/lim-100.md" };
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: For 100\n---\n# For 100\n\none\ntwo\nthree\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: limericks\ntitle: L\n---\n# L\n\na\na\nb\na\na\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, pair_policy);
    const before = try hashTree(io, a, root, &src_files);

    const out_ok = try std.fmt.allocPrint(a, "{s}/out-ok", .{root});
    const code_ok = try runAudit(io, a, root, policy_path, out_ok, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code_ok);
    const after_ok = try hashTree(io, a, root, &src_files);
    for (before, after_ok) |b, c| try std.testing.expectEqualStrings(b, c);

    // Failure: output inside content root is refused before any write.
    const bad_out = try std.fmt.allocPrint(a, "{s}/content/out-inside", .{root});
    const code_bad = try runAudit(io, a, root, policy_path, bad_out, null, &.{});
    try std.testing.expectEqual(@as(u8, 3), code_bad);
    const after_bad = try hashTree(io, a, root, &src_files);
    for (before, after_bad) |b, c| try std.testing.expectEqualStrings(b, c);
}

test "symlink refusal and unmarked output refusal" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "sym-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const external = try std.fmt.allocPrint(a, "{s}/external", .{root});
    try makeTree(io, a, external, &.{.{ .path = "escaped.md", .data = "---\nid: escaped/OUTSIDE\nparent: escaped\nstatus: published\n---\n# outside\n" }});
    try std.Io.Dir.cwd().createDirPath(io, content);
    // An in-tree symlink directory is never followed: discovery skips it and
    // the audit completes without reading the external target.
    try std.Io.Dir.cwd().symLink(io, "../external", try std.fmt.allocPrint(a, "{s}/lorelog", .{content}), .{ .is_directory = true });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code);
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, json_bytes, "escaped/OUTSIDE") == null);

    // A content root that is itself a symlink is refused before any traversal.
    const root2 = try tmpPath(a, tmp, "sym-root2");
    const external2 = try std.fmt.allocPrint(a, "{s}/external2", .{root2});
    const real_content = try std.fmt.allocPrint(a, "{s}/real", .{root2});
    try makeTree(io, a, real_content, &.{.{ .path = "lorelog/llg.md", .data = "---\nid: lorelog/LLG\nparent: lorelog\nstatus: published\n---\n" }});
    try std.Io.Dir.cwd().createDirPath(io, root2);
    try std.Io.Dir.cwd().symLink(io, "real", try std.fmt.allocPrint(a, "{s}/content", .{root2}), .{ .is_directory = true });
    const policy2 = try writePolicyJson(io, a, root2, bare_policy);
    const out2 = try std.fmt.allocPrint(a, "{s}/out", .{root2});
    const code_sym = try runAudit(io, a, root2, policy2, out2, null, &.{});
    try std.testing.expectEqual(@as(u8, 3), code_sym);
    _ = external2;

    // Unmarked non-empty output refused.
    const root3 = try tmpPath(a, tmp, "unmarked-root");
    const content3 = try std.fmt.allocPrint(a, "{s}/content", .{root3});
    try makeTree(io, a, content3, &.{.{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n" }});
    const policy3 = try writePolicyJson(io, a, root3, bare_policy);
    const out3 = try std.fmt.allocPrint(a, "{s}/out", .{root3});
    try std.Io.Dir.cwd().createDirPath(io, out3);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/precious.txt", .{out3}), .data = "mine" });
    const code3 = try runAudit(io, a, root3, policy3, out3, null, &.{});
    try std.testing.expectEqual(@as(u8, 3), code3);
}

test "delta mode reports changes with policy identity check" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: For 100\n---\n# For 100\n\nAwaiting context\nAwaiting context\nAwaiting context\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, one_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});

    const code1 = try runAudit(io, a, root, policy_path, out1, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code1);

    // Make the placeholder substantive with a different verse count (3 -> 2),
    // proving both the transition and verse-count delta are reported.
    const hai = try std.fmt.allocPrint(a, "{s}/haikus/hai-100.md", .{content});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = hai, .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: For 100\n---\n# For 100\n\nreal one\nreal two\nreal three\n\nsecond unit\nsecond two\nsecond three\n" });

    const prev_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    const code2 = try runAudit(io, a, root, policy_path, out2, prev_report, &.{});
    try std.testing.expectEqual(@as(u8, 0), code2);

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const delta = parsed.value.object.get("delta").?;
    try std.testing.expectEqualStrings("true", if (delta.object.get("present").?.bool) "true" else "false");
    const changes = delta.object.get("changes").?.array.items;
    var found_transition = false;
    var found_verse = false;
    for (changes) |c| {
        const kind = c.object.get("kind").?.string;
        if (util.eql(kind, "placeholder_to_substantive")) found_transition = true;
        if (util.eql(kind, "verse_changed")) found_verse = true;
    }
    try std.testing.expect(found_transition);
    try std.testing.expect(found_verse);

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var v2_parsed = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    const v2_changes = v2_parsed.value.object.get("delta").?.object.get("changes").?.array.items;
    var found_structured_coverage = false;
    for (v2_changes) |c| {
        const kind = c.object.get("kind").?.string;
        if (!util.eql(kind, "coverage_changed")) continue;
        found_structured_coverage = true;
        try std.testing.expect(c.object.get("from") == null);
        try std.testing.expect(c.object.get("to") == null);
        const from_coverage = c.object.get("from_coverage").?.array.items;
        const to_coverage = c.object.get("to_coverage").?.array.items;
        try std.testing.expectEqual(from_coverage.len, to_coverage.len);
        var found_haiku = false;
        for (from_coverage, to_coverage) |from_row, to_row| {
            if (!util.eql(from_row.object.get("type").?.string, "haiku")) continue;
            found_haiku = true;
            try std.testing.expectEqualStrings("present_placeholder", from_row.object.get("state").?.string);
            try std.testing.expectEqualStrings("present_substantive", to_row.object.get("state").?.string);
        }
        try std.testing.expect(found_haiku);
    }
    try std.testing.expect(found_structured_coverage);

    // Policy identity mismatch refuses delta.
    const other_policy = try std.fmt.allocPrint(a, "{s}/other-policy.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = other_policy, .data = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"}}" });
    const out3 = try std.fmt.allocPrint(a, "{s}/out3", .{root});
    const code3 = try runAudit(io, a, root, other_policy, out3, prev_report, &.{});
    try std.testing.expectEqual(@as(u8, 4), code3);
}

test "schema v2 coverage deltas decode empty prior coverage and preserve schema v1 bytes" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const draft_golden = try output.readFileAlloc(io, std.Io.Dir.cwd(), "fixtures/v1-byte-compat/draft-report.json", a);
    const publish_delta_golden = try output.readFileAlloc(io, std.Io.Dir.cwd(), "fixtures/v1-byte-compat/publish-delta-report.json", a);
    const published_golden = try output.readFileAlloc(io, std.Io.Dir.cwd(), "fixtures/v1-byte-compat/published-report.json", a);
    const unpublish_delta_golden = try output.readFileAlloc(io, std.Io.Dir.cwd(), "fixtures/v1-byte-compat/unpublish-delta-report.json", a);
    const status_policy = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"excluded_statuses\":[\"draft\"],\"exact_mappings\":{}}\n";
    const haiku_data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\nstatus: published\n---\n# H\n\none\ntwo\nthree\n";

    const Case = struct {
        name: []const u8,
        initial_status: []const u8,
        final_status: []const u8,
        initial_golden: []const u8,
        delta_golden: []const u8,
        from_len: usize,
        to_len: usize,
    };
    const cases = [_]Case{
        .{ .name = "publish", .initial_status = "draft", .final_status = "published", .initial_golden = draft_golden, .delta_golden = publish_delta_golden, .from_len = 0, .to_len = 1 },
        .{ .name = "unpublish", .initial_status = "published", .final_status = "draft", .initial_golden = published_golden, .delta_golden = unpublish_delta_golden, .from_len = 1, .to_len = 0 },
    };

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    for (cases) |case| {
        const suffix = try std.fmt.allocPrint(a, "{s}-status-root", .{case.name});
        const root = try tmpPath(a, tmp, suffix);
        const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
        const initial_source = try std.fmt.allocPrint(a, "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: {s}\n---\n# 100\n", .{case.initial_status});
        try makeTree(io, a, content, &.{
            .{ .path = "lorelog/llg-100.md", .data = initial_source },
            .{ .path = "haikus/hai-100.md", .data = haiku_data },
        });
        const policy_path = try writePolicyJson(io, a, root, status_policy);
        const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
        const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});

        try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &.{"--format=json"}));
        const initial_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out1}), a);
        try std.testing.expectEqualStrings(case.initial_golden, initial_bytes);

        const final_source = try std.fmt.allocPrint(a, "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: {s}\n---\n# 100\n", .{case.final_status});
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/lorelog/llg-100.md", .{content}), .data = final_source });
        const previous_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
        try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, previous_report, &.{"--format=json"}));

        const delta_v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
        try std.testing.expectEqualStrings(case.delta_golden, delta_v1_bytes);

        const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
        var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
        const changes = v2.value.object.get("delta").?.object.get("changes").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), changes.len);
        const change = changes[0].object;
        try std.testing.expectEqualStrings("coverage_changed", change.get("kind").?.string);
        try std.testing.expect(change.get("from") == null);
        try std.testing.expect(change.get("to") == null);
        const from_rows = change.get("from_coverage").?.array.items;
        const to_rows = change.get("to_coverage").?.array.items;
        try std.testing.expectEqual(case.from_len, from_rows.len);
        try std.testing.expectEqual(case.to_len, to_rows.len);
        if (from_rows.len == 1) {
            try std.testing.expectEqualStrings("haiku", from_rows[0].object.get("type").?.string);
            try std.testing.expectEqualStrings("present_substantive", from_rows[0].object.get("state").?.string);
        }
        if (to_rows.len == 1) {
            try std.testing.expectEqualStrings("haiku", to_rows[0].object.get("type").?.string);
            try std.testing.expectEqualStrings("present_substantive", to_rows[0].object.get("state").?.string);
        }
    }
}

test "schema v2 detects structured coverage change hidden by legacy encoding" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "collision-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "before/source.md", .data = "---\nid: before/ID-1\nparent: before\nstatus: published\n---\n# Source\n" },
    });
    const collision_policy = "{\"schema_version\":1,\"eligible_collections\":{\"before\":[\"haiku\",\"limerick\"],\"after\":[\"haiku:missing,limerick\"]},\"poetry_collections\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, collision_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});

    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &.{"--format=all"}));
    const before_v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out1}), a);
    var before_v1 = try std.json.parseFromSlice(std.json.Value, a, before_v1_bytes, .{});
    const before_v1_coverage = before_v1.value.object.get("records").?.array.items[0].object.get("coverage").?.string;
    const before_v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out1}), a);
    var before_v2 = try std.json.parseFromSlice(std.json.Value, a, before_v2_bytes, .{});
    const before_v2_coverage = before_v2.value.object.get("records").?.array.items[0].object.get("coverage").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), before_v2_coverage.len);
    try std.testing.expectEqualStrings("haiku", before_v2_coverage[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("limerick", before_v2_coverage[1].object.get("type").?.string);

    const old_path = try std.fmt.allocPrint(a, "{s}/before/source.md", .{content});
    const new_path = try std.fmt.allocPrint(a, "{s}/after/source.md", .{content});
    try std.Io.Dir.cwd().createDirPath(io, try std.fmt.allocPrint(a, "{s}/after", .{content}));
    try std.Io.Dir.cwd().rename(old_path, std.Io.Dir.cwd(), new_path, io);

    const previous_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, previous_report, &.{"--format=all"}));

    const after_v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    var after_v1 = try std.json.parseFromSlice(std.json.Value, a, after_v1_bytes, .{});
    const after_record = after_v1.value.object.get("records").?.array.items[0].object;
    try std.testing.expectEqualStrings(before_v1_coverage, after_record.get("coverage").?.string);
    try std.testing.expectEqual(@as(usize, 0), after_v1.value.object.get("delta").?.object.get("changes").?.array.items.len);

    const after_v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var after_v2 = try std.json.parseFromSlice(std.json.Value, a, after_v2_bytes, .{});
    const after_v2_coverage = after_v2.value.object.get("records").?.array.items[0].object.get("coverage").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), after_v2_coverage.len);
    try std.testing.expectEqualStrings("haiku:missing,limerick", after_v2_coverage[0].object.get("type").?.string);

    const changes = after_v2.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), changes.len);
    const change = changes[0].object;
    try std.testing.expectEqualStrings("coverage_changed", change.get("kind").?.string);
    try std.testing.expect(change.get("from") == null);
    try std.testing.expect(change.get("to") == null);
    const from_rows = change.get("from_coverage").?.array.items;
    const to_rows = change.get("to_coverage").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), from_rows.len);
    try std.testing.expectEqual(@as(usize, 1), to_rows.len);
    try std.testing.expectEqualStrings("haiku", from_rows[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("missing", from_rows[0].object.get("state").?.string);
    try std.testing.expectEqualStrings("limerick", from_rows[1].object.get("type").?.string);
    try std.testing.expectEqualStrings("missing", from_rows[1].object.get("state").?.string);
    try std.testing.expectEqualStrings("haiku:missing,limerick", to_rows[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("missing", to_rows[0].object.get("state").?.string);

    const md_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "`[{\"type\":\"haiku\",\"state\":\"missing\"},{\"type\":\"limerick\",\"state\":\"missing\"}]`") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "`[{\"type\":\"haiku:missing,limerick\",\"state\":\"missing\"}]`") != null);

    const html_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/changes.html", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "[{&quot;type&quot;:&quot;haiku&quot;,&quot;state&quot;:&quot;missing&quot;},{&quot;type&quot;:&quot;limerick&quot;,&quot;state&quot;:&quot;missing&quot;}]") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "[{&quot;type&quot;:&quot;haiku:missing,limerick&quot;,&quot;state&quot;:&quot;missing&quot;}]") != null);
}

test "schema v2 duplicated source rows are unchanged regardless of baseline row order" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "duplicate-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const source_data = "---\nid: before/ID-1\nparent: before\nstatus: published\n---\n# Source\n";
    try makeTree(io, a, content, &.{
        .{ .path = "before/source.md", .data = source_data },
        .{ .path = "after/source.md", .data = source_data },
    });
    const collision_policy = "{\"schema_version\":1,\"eligible_collections\":{\"before\":[\"haiku\",\"limerick\"],\"after\":[\"haiku:missing,limerick\"]},\"poetry_collections\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, collision_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const audit_args = [_][]const u8{ "--format=json", "--fail-on=none" };
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &audit_args));

    const previous_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, previous_report, &audit_args));
    const v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    var v1 = try std.json.parseFromSlice(std.json.Value, a, v1_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), v1.value.object.get("delta").?.object.get("changes").?.array.items.len);
    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), v2.value.object.get("delta").?.object.get("changes").?.array.items.len);

    const baseline_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), previous_report, a);
    var baseline = try std.json.parseFromSlice(std.json.Value, a, baseline_bytes, .{});
    const records = baseline.value.object.get("records").?.array;
    try std.testing.expectEqual(@as(usize, 2), records.items.len);
    std.mem.reverse(std.json.Value, records.items);
    try baseline.value.object.put(a, "records", .{ .array = records });
    const reversed_bytes = try std.json.Stringify.valueAlloc(a, baseline.value, .{});
    const reversed_report = try std.fmt.allocPrint(a, "{s}/reversed-report.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = reversed_report, .data = reversed_bytes });

    const out3 = try std.fmt.allocPrint(a, "{s}/out3", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out3, reversed_report, &audit_args));
    const reversed_v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out3}), a);
    var reversed_v1 = try std.json.parseFromSlice(std.json.Value, a, reversed_v1_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), reversed_v1.value.object.get("delta").?.object.get("changes").?.array.items.len);
    const reversed_v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out3}), a);
    var reversed_v2 = try std.json.parseFromSlice(std.json.Value, a, reversed_v2_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), reversed_v2.value.object.get("delta").?.object.get("changes").?.array.items.len);
}

test "human reports use schema v2 duplicate-aware delta" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "human-dup-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const one_unit = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# A\n\na\nb\nc\n";
    const two_units = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# B\n\nd\ne\nf\n\ng\nh\ni\n";
    try makeTree(io, a, content, &.{
        .{ .path = "owners/a.md", .data = "---\nid: owners/A\nparent: owners\nstatus: published\n---\n# A\n" },
        .{ .path = "haikus/a.md", .data = one_unit },
        .{ .path = "haikus/b.md", .data = two_units },
    });
    const policy = "{\"schema_version\":1,\"eligible_collections\":{\"owners\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, policy);
    const audit_args = [_][]const u8{ "--format=all", "--fail-on=none" };
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &audit_args));

    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});
    const previous_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, previous_report, &audit_args));

    const v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    var v1 = try std.json.parseFromSlice(std.json.Value, a, v1_bytes, .{});
    const v1_changes = v1.value.object.get("delta").?.object.get("changes").?.array.items;
    for (v1_changes) |change| {
        try std.testing.expect(!util.eql(change.object.get("kind").?.string, "verse_changed"));
    }

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), v2.value.object.get("delta").?.object.get("changes").?.array.items.len);

    const md_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "verse_changed") == null);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "No changes versus the previous report.") != null);

    const html_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/changes.html", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "verse_changed") == null);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "No changes versus the previous report.") != null);
}

test "schema v2 duplicate delta rows carry source paths and directions" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-dup-path-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const one_unit = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# A\n\na\nb\nc\n";
    const two_units = "---\nid: haikus/H\nparent: owners/A\nstatus: published\n---\n# B\n\nd\ne\nf\n\ng\nh\ni\n";
    try makeTree(io, a, content, &.{
        .{ .path = "owners/a.md", .data = "---\nid: owners/A\nparent: owners\nstatus: published\n---\n# A\n" },
        .{ .path = "haikus/a.md", .data = one_unit },
        .{ .path = "haikus/b.md", .data = two_units },
    });
    const policy = "{\"schema_version\":1,\"eligible_collections\":{\"owners\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, policy);
    const audit_args = [_][]const u8{ "--format=all", "--fail-on=none" };
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &audit_args));

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/a.md", .{content}), .data = two_units });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/b.md", .{content}), .data = one_unit });
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});
    const previous_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, previous_report, &audit_args));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    const changes = v2.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), changes.len);
    for (changes) |change| {
        try std.testing.expectEqualStrings("verse_changed", change.object.get("kind").?.string);
        try std.testing.expectEqualStrings("haikus/H", change.object.get("record_id").?.string);
    }
    try std.testing.expectEqualStrings("haikus/a.md", changes[0].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("1", changes[0].object.get("from").?.string);
    try std.testing.expectEqualStrings("2", changes[0].object.get("to").?.string);
    try std.testing.expectEqualStrings("haikus/b.md", changes[1].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("2", changes[1].object.get("from").?.string);
    try std.testing.expectEqualStrings("1", changes[1].object.get("to").?.string);

    const md_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "| `verse_changed` | `haikus/H` | `haikus/a.md` | `1` | `2` |") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_bytes, "| `verse_changed` | `haikus/H` | `haikus/b.md` | `2` | `1` |") != null);

    const html_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/changes.html", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "<code>haikus/H</code></td><td><code>haikus/a.md</code></td><td>1</td><td>2</td>") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_bytes, "<code>haikus/H</code></td><td><code>haikus/b.md</code></td><td>2</td><td>1</td>") != null);
}

test "report v2 duplicated physical participants carry source paths across exception kinds" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-all-participant-paths-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const verse_body = "\n\nx\ny\nz\n";
    try makeTree(io, a, content, &.{
        .{ .path = "owners/a.md", .data = "---\nid: owners/A\nparent: owners\nstatus: published\n---\n# A\n" },
        .{ .path = "owners/b.md", .data = "---\nid: owners/B\nparent: owners\nstatus: published\n---\n# B\n" },
        .{ .path = "owners/dead-a.md", .data = "---\nid: owners/D\nparent: owners\nstatus: published\nrelations: [relates_to=haikus/NOPE]\n---\n# D1\n" },
        .{ .path = "owners/dead-b.md", .data = "---\nid: owners/D\nparent: owners\nstatus: published\nrelations: [relates_to=haikus/NOPE]\n---\n# D2\n" },
        .{ .path = "haikus/a.md", .data = "---\nid: haikus/H\nparent: owners/A\nstatus: published\nrelations: [relates_to=owners/B]\n---\n# A\n" ++ verse_body },
        .{ .path = "haikus/b.md", .data = "---\nid: haikus/H\nstatus: published\n---\n# B\n" ++ verse_body },
        .{ .path = "haikus/c.md", .data = "---\nid: haikus/H\nstatus: published\n---\n# C\n" ++ verse_body },
        .{ .path = "haikus/missing-a.md", .data = "---\nid: haikus/MISS\nparent: owners/ABSENT\nstatus: published\n---\n# M1\n" ++ verse_body },
        .{ .path = "haikus/missing-b.md", .data = "---\nid: haikus/MISS\nparent: owners/ABSENT\nstatus: published\n---\n# M2\n" ++ verse_body },
        .{ .path = "haikus/target.md", .data = "---\nid: haikus/T\nstatus: published\n---\n# T\n" ++ verse_body },
        .{ .path = "haikus/impossible-a.md", .data = "---\nid: haikus/IMP\nparent: haikus/T\nstatus: published\n---\n# I1\n" ++ verse_body },
        .{ .path = "haikus/impossible-b.md", .data = "---\nid: haikus/IMP\nparent: haikus/T\nstatus: published\n---\n# I2\n" ++ verse_body },
        .{ .path = "haikus/exact-a.md", .data = "---\nid: haikus/EXACT\nstatus: published\n---\n# E1\n" ++ verse_body },
        .{ .path = "haikus/exact-b.md", .data = "---\nid: haikus/EXACT\nstatus: published\n---\n# E2\n" ++ verse_body },
    });
    const policy = "{\"schema_version\":1,\"eligible_collections\":{\"owners\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{\"haikus/H\":\"owners/B\",\"haikus/EXACT\":\"owners/ABSENT\"}}\n";
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    const exceptions = v2.value.object.get("exceptions").?.array.items;

    var disagreement_count: usize = 0;
    var missing_count: usize = 0;
    var impossible_count: usize = 0;
    var dead_count: usize = 0;
    var exact_count: usize = 0;
    var missing_a = false;
    var missing_b = false;
    var impossible_a = false;
    var impossible_b = false;
    var dead_a = false;
    var dead_b = false;
    var exact_a = false;
    var exact_b = false;
    for (exceptions) |e| {
        const rule = e.object.get("rule_id").?.string;
        const subject = e.object.get("subject").?.string;
        const participants = e.object.get("participants").?.array.items;
        if (util.eql(rule, "mapping_disagreement") and util.eql(subject, "haikus/H")) {
            disagreement_count += 1;
            var poetry_count: usize = 0;
            for (participants) |participant| {
                if (participant.object.get("source_path")) |path| {
                    try std.testing.expect(!util.eql(path.string, "haikus/b.md"));
                    try std.testing.expect(!util.eql(path.string, "haikus/c.md"));
                }
                if (util.eql(participant.object.get("role").?.string, "poetry")) {
                    poetry_count += 1;
                    try std.testing.expectEqualStrings("haikus/H", participant.object.get("id").?.string);
                    try std.testing.expectEqualStrings("haikus/a.md", participant.object.get("source_path").?.string);
                }
            }
            try std.testing.expectEqual(@as(usize, 1), poetry_count);
        } else if (util.eql(rule, "missing_target") and util.eql(subject, "haikus/MISS")) {
            missing_count += 1;
            for (participants) |participant| {
                if (!util.eql(participant.object.get("role").?.string, "poetry")) continue;
                const path = participant.object.get("source_path").?.string;
                if (util.eql(path, "haikus/missing-a.md")) missing_a = true;
                if (util.eql(path, "haikus/missing-b.md")) missing_b = true;
            }
        } else if (util.eql(rule, "mapping_target_not_source") and util.eql(subject, "haikus/IMP")) {
            impossible_count += 1;
            for (participants) |participant| {
                if (!util.eql(participant.object.get("role").?.string, "poetry")) continue;
                const path = participant.object.get("source_path").?.string;
                if (util.eql(path, "haikus/impossible-a.md")) impossible_a = true;
                if (util.eql(path, "haikus/impossible-b.md")) impossible_b = true;
            }
        } else if (util.eql(rule, "dead_reference") and util.eql(subject, "owners/D")) {
            dead_count += 1;
            for (participants) |participant| {
                if (!util.eql(participant.object.get("role").?.string, "source")) continue;
                const path = participant.object.get("source_path").?.string;
                if (util.eql(path, "owners/dead-a.md")) dead_a = true;
                if (util.eql(path, "owners/dead-b.md")) dead_b = true;
            }
        } else if (util.eql(rule, "missing_policy_target") and util.eql(subject, "haikus/EXACT")) {
            exact_count += 1;
            for (participants) |participant| {
                if (!util.eql(participant.object.get("role").?.string, "poetry")) continue;
                const path = participant.object.get("source_path").?.string;
                if (util.eql(path, "haikus/exact-a.md")) exact_a = true;
                if (util.eql(path, "haikus/exact-b.md")) exact_b = true;
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 1), disagreement_count);
    try std.testing.expectEqual(@as(usize, 2), missing_count);
    try std.testing.expectEqual(@as(usize, 2), impossible_count);
    try std.testing.expectEqual(@as(usize, 2), dead_count);
    try std.testing.expectEqual(@as(usize, 1), exact_count);
    try std.testing.expect(missing_a and missing_b);
    try std.testing.expect(impossible_a and impossible_b);
    try std.testing.expect(dead_a and dead_b);
    try std.testing.expect(exact_a and exact_b);
}

test "schema v2 delta represents records without canonical ids by source path" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "v2-no-id-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "owners/good.md", .data = "---\nid: owners/G\nparent: owners\nstatus: published\n---\n# G\n" },
    });
    const policy = "{\"schema_version\":1,\"eligible_collections\":{\"owners\":[\"haiku\"]},\"poetry_collections\":{},\"exact_mappings\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, policy);
    const audit_args = [_][]const u8{ "--format=json", "--fail-on=none" };
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &audit_args));

    const broken_path = try std.fmt.allocPrint(a, "{s}/owners/broken.md", .{content});
    const broken_data = "---\nparent: owners\nstatus: published\n# Broken\n";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = broken_path, .data = broken_data });
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});
    const first_previous = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out2, first_previous, &audit_args));

    const added_v1_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    var added_v1 = try std.json.parseFromSlice(std.json.Value, a, added_v1_bytes, .{});
    try std.testing.expectEqual(@as(usize, 0), added_v1.value.object.get("delta").?.object.get("changes").?.array.items.len);
    const added_v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), a);
    var added_v2 = try std.json.parseFromSlice(std.json.Value, a, added_v2_bytes, .{});
    const added_changes = added_v2.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), added_changes.len);
    try std.testing.expectEqualStrings("added_record", added_changes[0].object.get("kind").?.string);
    try std.testing.expect(added_changes[0].object.get("record_id").? == .null);
    try std.testing.expectEqualStrings("owners/broken.md", added_changes[0].object.get("source_path").?.string);

    const moved_path = try std.fmt.allocPrint(a, "{s}/owners/moved.md", .{content});
    try std.Io.Dir.cwd().rename(broken_path, std.Io.Dir.cwd(), moved_path, io);
    const out3 = try std.fmt.allocPrint(a, "{s}/out3", .{root});
    const second_previous = try std.fmt.allocPrint(a, "{s}/report.json", .{out2});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out3, second_previous, &audit_args));
    const moved_v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out3}), a);
    var moved_v2 = try std.json.parseFromSlice(std.json.Value, a, moved_v2_bytes, .{});
    const moved_changes = moved_v2.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), moved_changes.len);
    try std.testing.expectEqualStrings("added_record", moved_changes[0].object.get("kind").?.string);
    try std.testing.expect(moved_changes[0].object.get("record_id").? == .null);
    try std.testing.expectEqualStrings("owners/moved.md", moved_changes[0].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("removed_record", moved_changes[1].object.get("kind").?.string);
    try std.testing.expect(moved_changes[1].object.get("record_id").? == .null);
    try std.testing.expectEqualStrings("owners/broken.md", moved_changes[1].object.get("source_path").?.string);

    const previous_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), second_previous, a);
    var duplicated_previous = try std.json.parseFromSlice(std.json.Value, a, previous_bytes, .{});
    var records = duplicated_previous.value.object.get("records").?.array;
    var broken_index: ?usize = null;
    for (records.items, 0..) |record, i| {
        if (util.eql(record.object.get("source_path").?.string, "owners/broken.md")) broken_index = i;
    }
    try records.append(records.items[broken_index.?]);
    try duplicated_previous.value.object.put(a, "records", .{ .array = records });
    const duplicated_bytes = try std.json.Stringify.valueAlloc(a, duplicated_previous.value, .{});
    const duplicated_report = try std.fmt.allocPrint(a, "{s}/duplicated-report.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = duplicated_report, .data = duplicated_bytes });
    const out4 = try std.fmt.allocPrint(a, "{s}/out4", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out4, duplicated_report, &audit_args));
    const v2_stat = std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out4}), .{});
    try std.testing.expectError(error.FileNotFound, v2_stat);
}

const PreviousRecordMutation = enum {
    trailing_comma_coverage,
    empty_coverage,
    missing_kind_invalid_coverage,
    non_string_kind_invalid_coverage,
};

fn writeFirstRecordMutation(io: std.Io, a: std.mem.Allocator, src: []const u8, out: []const u8, mutation: PreviousRecordMutation) !void {
    const bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), src, a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{});
    const records = parsed.value.object.get("records").?.array.items;
    const rec = &records[0];
    switch (mutation) {
        .trailing_comma_coverage => try rec.object.put(a, "coverage", .{ .string = "haiku:missing," }),
        .empty_coverage => try rec.object.put(a, "coverage", .{ .string = "" }),
        .missing_kind_invalid_coverage => {
            _ = rec.object.orderedRemove("kind");
            try rec.object.put(a, "coverage", .{ .string = "haiku:invalid" });
        },
        .non_string_kind_invalid_coverage => {
            try rec.object.put(a, "kind", .{ .integer = 1 });
            try rec.object.put(a, "coverage", .{ .string = "haiku:invalid" });
        },
    }
    const out_bytes = try std.json.Stringify.valueAlloc(a, parsed.value, .{});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = out, .data = out_bytes });
}

test "invalid previous coverage state rejects the previous report" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "invalid-prior-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const status_policy = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"excluded_statuses\":[\"draft\"],\"exact_mappings\":{}}\n";
    const policy_path = try writePolicyJson(io, a, root, status_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out1, null, &.{"--format=json"}));

    const report_path = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    const report_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), report_path, a);
    const needle = "haiku:missing";
    const pos = std.mem.indexOf(u8, report_bytes, needle).?;
    const mutated = try std.fmt.allocPrint(a, "{s}haiku:invalid{s}", .{ report_bytes[0..pos], report_bytes[pos + needle.len ..] });
    const bad_report = try std.fmt.allocPrint(a, "{s}/bad-report.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = bad_report, .data = mutated });

    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out2, bad_report, &.{"--format=json"}));
    const v2_stat = std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out2}), .{});
    try std.testing.expectError(error.FileNotFound, v2_stat);

    const mutations = [_]PreviousRecordMutation{
        .trailing_comma_coverage,
        .empty_coverage,
        .missing_kind_invalid_coverage,
        .non_string_kind_invalid_coverage,
    };
    for (mutations, 0..) |mutation, i| {
        const mutated_report = try std.fmt.allocPrint(a, "{s}/mutated-{d}.json", .{ root, i });
        const out_mutated = try std.fmt.allocPrint(a, "{s}/out-mutated-{d}", .{ root, i });
        try writeFirstRecordMutation(io, a, report_path, mutated_report, mutation);
        try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_mutated, mutated_report, &.{"--format=json"}));
        try std.testing.expectError(
            error.FileNotFound,
            std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.json", .{out_mutated}), .{}),
        );
        try std.testing.expectError(
            error.FileNotFound,
            std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}{s}/report.json", .{ out_mutated, util.stage_suffix }), .{}),
        );
    }
}

test "fail-on exit codes" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "exit-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "lorelog/bad.md", .data = "---\nid: lorelog/BAD\nparent: lorelog\nstatus: published\n" }, // unclosed
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/o1", .{root});
    const c1 = try runAudit(io, a, root, policy_path, out1, null, &.{"--fail-on=structural"});
    try std.testing.expectEqual(@as(u8, 1), c1);
    const out2 = try std.fmt.allocPrint(a, "{s}/o2", .{root});
    const c2 = try runAudit(io, a, root, policy_path, out2, null, &.{"--fail-on=none"});
    try std.testing.expectEqual(@as(u8, 0), c2);
}

test "path-derived poetry, fence-at-eof, and trailing-slash out are safe" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "safe-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        // Parseable frontmatter with no id: must not panic in density/type stats.
        .{ .path = "haikus/hai-noid.md", .data = "---\nparent: haikus\nstatus: published\n---\n# no id\n" },
        // File that closes frontmatter at EOF with no trailing newline: the
        // body_offset clamp must keep the body slice in bounds.
        .{ .path = "haikus/hai-eof.md", .data = "---\nid: haikus/HAI-EOF\nparent: haikus\n---" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out/", .{root}); // trailing slash
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code);
    // The report tree must exist despite the trailing-slash --out, and the
    // no-id record must carry its path-derived canonical identity.
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}report.json", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, json_bytes, "\"id\": \"haikus/hai-noid\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json_bytes, "missing_id") == null);
}

test "path-derived identity, explicit override, duplicates, and changelog dates" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "identity-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/path-derived.md", .data = "# Path derived\n" },
        .{ .path = "lorelog/explicit.md", .data = "---\nid: lorelog/EXPLICIT-OVERRIDE\n---\n# Explicit\n" },
        .{ .path = "changelog/2026-04-22-init.md", .data = "# Init\n" },
        .{ .path = "haikus/hai-100.md", .data = "# Path haiku\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/override-collider.md", .data = "---\nid: haikus/hai-100\n---\n# Override collider\n" },
    });

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, bare_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, bare_policy),
    });

    var saw_path_derived = false;
    var saw_explicit = false;
    var saw_changelog = false;
    var saw_path_haiku = false;
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, "lorelog/path-derived.md")) {
            saw_path_derived = true;
            try std.testing.expectEqualStrings("lorelog/path-derived", rec.id.?);
            try std.testing.expect(rec.malformed_reason == null);
        } else if (util.eql(rec.source_path, "lorelog/explicit.md")) {
            saw_explicit = true;
            try std.testing.expectEqualStrings("lorelog/EXPLICIT-OVERRIDE", rec.id.?);
            try std.testing.expect(rec.malformed_reason == null);
        } else if (util.eql(rec.source_path, "changelog/2026-04-22-init.md")) {
            saw_changelog = true;
            try std.testing.expectEqualStrings("changelog/2026-04-22-init", rec.id.?);
            try std.testing.expect(rec.malformed_reason == null);
        } else if (util.eql(rec.source_path, "haikus/hai-100.md")) {
            saw_path_haiku = true;
            try std.testing.expectEqualStrings("haikus/hai-100", rec.id.?);
            try std.testing.expect(rec.malformed_reason == null);
        }
    }
    try std.testing.expect(saw_path_derived);
    try std.testing.expect(saw_explicit);
    try std.testing.expect(saw_changelog);
    try std.testing.expect(saw_path_haiku);

    var duplicate_count: usize = 0;
    for (audit.exceptions) |e| {
        try std.testing.expectEqualStrings("duplicate_id", e.kind);
        try std.testing.expectEqualStrings("haikus/hai-100", e.record_id);
        try std.testing.expect(std.mem.indexOf(u8, e.detail, "missing_id") == null);
        duplicate_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), duplicate_count);
}

test "invalid explicit ids and invalid source paths remain malformed" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "invalid-identity-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/invalid.md", .data = "---\nid: bad id\n---\n# Bad explicit\n" },
        .{ .path = "lorelog/valid.md", .data = "---\nid: lorelog/invalid\n---\n# Valid collider\n" },
        .{ .path = "lorelog/bad path.md", .data = "# Bad path\n" },
    });

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, bare_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, bare_policy),
    });

    var saw_bad_explicit = false;
    var saw_bad_path = false;
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, "lorelog/invalid.md")) {
            saw_bad_explicit = true;
            try std.testing.expect(rec.id == null);
            try std.testing.expect(rec.malformed_reason.? == .malformed_field);
        } else if (util.eql(rec.source_path, "lorelog/bad path.md")) {
            saw_bad_path = true;
            try std.testing.expect(rec.id == null);
            try std.testing.expect(rec.malformed_reason.? == .invalid_path);
        }
    }
    try std.testing.expect(saw_bad_explicit);
    try std.testing.expect(saw_bad_path);

    var saw_invalid_path = false;
    var saw_malformed_field = false;
    for (audit.exceptions) |e| {
        try std.testing.expectEqualStrings("malformed_record", e.kind);
        try std.testing.expect(std.mem.indexOf(u8, e.detail, "missing_id") == null);
        if (std.mem.indexOf(u8, e.detail, "invalid_path") != null) saw_invalid_path = true;
        if (std.mem.indexOf(u8, e.detail, "malformed_field") != null) saw_malformed_field = true;
    }
    try std.testing.expect(saw_invalid_path);
    try std.testing.expect(saw_malformed_field);
    for (audit.exceptions) |e| {
        try std.testing.expect(!util.eql(e.kind, "duplicate_id"));
    }
}

test "invalid paths are excluded from canonical indexing and mapping evidence" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "invalid-path-mapping-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/bad path.md", .data = "---\nrelations: [relates_to=haikus/hai-100]\n---\n# Bad path\n" },
        .{ .path = "lorelog/bad override path.md", .data = "---\nid: lorelog/override\nrelations: [relates_to=haikus/hai-100]\n---\n# Bad override\n" },
        .{ .path = "haikus/hai-100.md", .data = "# Poem\n\none\ntwo\nthree\n" },
    });

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, bare_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, bare_policy),
    });

    try std.testing.expect(audit.index.get("lorelog/override") == null);
    var saw_poem = false;
    var invalid_path_records: usize = 0;
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, "haikus/hai-100.md")) {
            saw_poem = true;
            try std.testing.expectEqual(@as(usize, 0), rec.claims.len);
            try std.testing.expect(rec.alignment.? == .orphan);
        }
        if (rec.malformed_reason != null and rec.malformed_reason.? == .invalid_path) invalid_path_records += 1;
    }
    try std.testing.expect(saw_poem);
    try std.testing.expectEqual(@as(usize, 2), invalid_path_records);

    var malformed_invalid_path: usize = 0;
    for (audit.exceptions) |e| {
        if (util.eql(e.kind, "malformed_record") and std.mem.indexOf(u8, e.detail, "invalid_path") != null) malformed_invalid_path += 1;
        try std.testing.expect(!util.eql(e.kind, "dead_reference"));
    }
    try std.testing.expectEqual(@as(usize, 2), malformed_invalid_path);
}

test "lowercase md and mdx pages collide on one derived identity" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "mdx-collision-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "guides/Guide.md", .data = "# Markdown\n" },
        .{ .path = "guides/Guide.mdx", .data = "# MDX\n" },
        .{ .path = "guides/Ignored.MDX", .data = "# ignored\n" },
    });

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, bare_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, bare_policy),
    });

    try std.testing.expectEqual(@as(usize, 2), audit.records.len);
    const hits = audit.index.get("guides/Guide") orelse &.{};
    try std.testing.expectEqual(@as(usize, 2), hits.len);
    var saw_duplicate = false;
    for (audit.exceptions) |e| {
        if (util.eql(e.kind, "duplicate_id") and util.eql(e.record_id, "guides/Guide")) saw_duplicate = true;
    }
    try std.testing.expect(saw_duplicate);
}

test "unchanged duplicate ids do not produce delta comparisons" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "duplicate-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/poem.md", .data = "# Derived\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/override.md", .data = "---\nid: haikus/poem\n---\n# Empty override\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out1 = try std.fmt.allocPrint(a, "{s}/out1", .{root});
    const out2 = try std.fmt.allocPrint(a, "{s}/out2", .{root});

    const code1 = try runAudit(io, a, root, policy_path, out1, null, &.{"--fail-on=none"});
    try std.testing.expectEqual(@as(u8, 0), code1);
    const prev_report = try std.fmt.allocPrint(a, "{s}/report.json", .{out1});
    const code2 = try runAudit(io, a, root, policy_path, out2, prev_report, &.{"--fail-on=none"});
    try std.testing.expectEqual(@as(u8, 0), code2);

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out2}), a);
    try std.testing.expect(std.mem.indexOf(u8, json_bytes, "duplicate_id") != null);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const delta = parsed.value.object.get("delta").?;
    const changes = delta.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 0), changes.len);
}

fn countAuditExceptions(audit: *const audit_mod.Audit, kind: []const u8) usize {
    var count: usize = 0;
    for (audit.exceptions) |e| {
        if (util.eql(e.kind, kind)) count += 1;
    }
    return count;
}

fn coverageForPath(audit: *const audit_mod.Audit, source_path: []const u8) ?audit_mod.CoverageClass {
    for (audit.records) |rec| {
        if (!util.eql(rec.source_path, source_path)) continue;
        if (rec.coverage_classes.len == 0) return null;
        return rec.coverage_classes[0];
    }
    return null;
}

test "collection filters retain malformed and duplicate structural scope" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"], "other": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;

    // A malformed physical record is scoped by the file that actually failed,
    // never by an explicit id it claims. The lorelog filter must therefore
    // keep the invalid-path structural failure visible.
    const malformed_root = try tmpPath(a, tmp, "scoped-malformed-root");
    const malformed_content = try std.fmt.allocPrint(a, "{s}/content", .{malformed_root});
    try makeTree(io, a, malformed_content, &.{
        .{ .path = "lorelog/bad path.md", .data = "---\nid: other/name\n---\n# Bad path\n" },
    });
    const malformed_policy = try writePolicyJson(io, a, malformed_root, policy);
    const malformed_full = try std.fmt.allocPrint(a, "{s}/out-full", .{malformed_root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, malformed_root, malformed_policy, malformed_full, null, &.{}));
    const malformed_scoped = try std.fmt.allocPrint(a, "{s}/out-scoped", .{malformed_root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, malformed_root, malformed_policy, malformed_scoped, null, &.{"--collection=lorelog"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, malformed_scoped, "malformed_record"));

    // A duplicate canonical id is a property of the whole duplicate set: the
    // participant physically in `other` keeps the structural failure visible
    // even when the first indexed participant is in `lorelog`.
    const duplicate_root = try tmpPath(a, tmp, "scoped-duplicate-root");
    const duplicate_content = try std.fmt.allocPrint(a, "{s}/content", .{duplicate_root});
    try makeTree(io, a, duplicate_content, &.{
        .{ .path = "lorelog/Target.md", .data = "# Target\n" },
        .{ .path = "other/Duplicate.md", .data = "---\nid: lorelog/Target\n---\n# Duplicate\n" },
    });
    const duplicate_policy = try writePolicyJson(io, a, duplicate_root, policy);
    const duplicate_full = try std.fmt.allocPrint(a, "{s}/out-full", .{duplicate_root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, duplicate_root, duplicate_policy, duplicate_full, null, &.{}));
    const duplicate_scoped = try std.fmt.allocPrint(a, "{s}/out-scoped", .{duplicate_root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, duplicate_root, duplicate_policy, duplicate_scoped, null, &.{"--collection=other"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, duplicate_scoped, "duplicate_id"));
}

fn expectOneToTwoVerseDelta(io: std.Io, a: std.mem.Allocator, report_path: []const u8) !void {
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), report_path, a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const changes = parsed.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), changes.len);
    try std.testing.expectEqualStrings("verse_changed", changes[0].object.get("kind").?.string);
    try std.testing.expectEqualStrings("haikus/Poem", changes[0].object.get("record_id").?.string);
    try std.testing.expectEqualStrings("1", changes[0].object.get("from").?.string);
    try std.testing.expectEqualStrings("2", changes[0].object.get("to").?.string);
}

fn expectIncludesOneToTwoVerseDelta(io: std.Io, a: std.mem.Allocator, report_path: []const u8) !void {
    const changes = try deltaChanges(io, a, report_path);
    for (changes) |change| {
        if (util.eql(change.object.get("kind").?.string, "verse_changed") and
            util.eql(change.object.get("record_id").?.string, "haikus/Poem") and
            util.eql(change.object.get("from").?.string, "1") and
            util.eql(change.object.get("to").?.string, "2")) return;
    }
    return error.TestExpectedEqual;
}

test "malformed explicit ids do not suppress canonical verse deltas" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const one_haiku = "# Poem\n\none\ntwo\nthree\n";
    const two_haiku = "# Poem\n\none\ntwo\nthree\n\nfour\nfive\nsix\n";
    const malformed_collision = "---\nid: haikus/Poem\n---\n# malformed collision\n";

    // Forward: the malformed explicit id appears only in the current tree.
    const fwd_root = try tmpPath(a, tmp, "malformed-delta-forward-root");
    const fwd_content = try std.fmt.allocPrint(a, "{s}/content", .{fwd_root});
    try makeTree(io, a, fwd_content, &.{
        .{ .path = "haikus/Poem.md", .data = one_haiku },
    });
    const fwd_policy = try writePolicyJson(io, a, fwd_root, bare_policy);
    const fwd_base = try std.fmt.allocPrint(a, "{s}/out-base", .{fwd_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, fwd_root, fwd_policy, fwd_base, null, &.{"--fail-on=none"}));
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/Poem.md", .{fwd_content}), .data = two_haiku });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/bad path.md", .{fwd_content}), .data = malformed_collision });
    const fwd_cur = try std.fmt.allocPrint(a, "{s}/out-current", .{fwd_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, fwd_root, fwd_policy, fwd_cur, try std.fmt.allocPrint(a, "{s}/report.json", .{fwd_base}), &.{"--fail-on=none"}));
    try expectOneToTwoVerseDelta(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{fwd_cur}));

    // Reverse: the malformed explicit id appears only in the baseline tree.
    const rev_root = try tmpPath(a, tmp, "malformed-delta-reverse-root");
    const rev_content = try std.fmt.allocPrint(a, "{s}/content", .{rev_root});
    try makeTree(io, a, rev_content, &.{
        .{ .path = "haikus/Poem.md", .data = one_haiku },
        .{ .path = "haikus/bad path.md", .data = malformed_collision },
    });
    const rev_policy = try writePolicyJson(io, a, rev_root, bare_policy);
    const rev_base = try std.fmt.allocPrint(a, "{s}/out-base", .{rev_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, rev_root, rev_policy, rev_base, null, &.{"--fail-on=none"}));
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/Poem.md", .{rev_content}), .data = two_haiku });
    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/haikus/bad path.md", .{rev_content}));
    const rev_cur = try std.fmt.allocPrint(a, "{s}/out-current", .{rev_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, rev_root, rev_policy, rev_cur, try std.fmt.allocPrint(a, "{s}/report.json", .{rev_base}), &.{"--fail-on=none"}));
    try expectOneToTwoVerseDelta(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{rev_cur}));
}

test "malformed explicit id collision is an added physical row in v2 delta" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const root = try tmpPath(a, tmp, "malformed-explicit-v2-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/Target.md", .data = "# Target\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const base_out = try std.fmt.allocPrint(a, "{s}/out-base", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, base_out, null, &.{"--fail-on=none"}));

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/A bad.md", .{content}),
        .data = "---\nid: haikus/Target\n---\n# malformed collision\n",
    });
    const current_out = try std.fmt.allocPrint(a, "{s}/out-current", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, current_out, try std.fmt.allocPrint(a, "{s}/report.json", .{base_out}), &.{"--fail-on=none"}));

    const v1_changes = try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{current_out}));
    try std.testing.expectEqual(@as(usize, 0), v1_changes.len);

    const v2_changes = try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{current_out}));
    try std.testing.expectEqual(@as(usize, 1), v2_changes.len);
    try std.testing.expectEqualStrings("added_record", v2_changes[0].object.get("kind").?.string);
    try std.testing.expectEqualStrings("haikus/A bad.md", v2_changes[0].object.get("source_path").?.string);
}

test "valid record does not inherit v2 delta from malformed previous row at another path" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const root = try tmpPath(a, tmp, "malformed-previous-v2-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/A bad.md", .data = "---\nid: haikus/Target\n---\n# malformed collision\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const base_out = try std.fmt.allocPrint(a, "{s}/out-base", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, base_out, null, &.{"--fail-on=none"}));

    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/haikus/A bad.md", .{content}));
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/Target.md", .{content}),
        .data = "# Target\n\none\ntwo\nthree\n",
    });
    const current_out = try std.fmt.allocPrint(a, "{s}/out-current", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, current_out, try std.fmt.allocPrint(a, "{s}/report.json", .{base_out}), &.{"--fail-on=none"}));

    const v2_changes = try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{current_out}));
    try std.testing.expectEqual(@as(usize, 2), v2_changes.len);
    try std.testing.expectEqualStrings("added_record", v2_changes[0].object.get("kind").?.string);
    try std.testing.expectEqualStrings("haikus/Target.md", v2_changes[0].object.get("source_path").?.string);
    try std.testing.expectEqualStrings("removed_record", v2_changes[1].object.get("kind").?.string);
    try std.testing.expectEqualStrings("haikus/A bad.md", v2_changes[1].object.get("source_path").?.string);
}

test "malformed collision does not block a unique canonical path move in v2 delta" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const root = try tmpPath(a, tmp, "malformed-canonical-move-v2-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const valid_poem = "---\nid: haikus/Target\n---\n# Target\n\none\ntwo\nthree\n";
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/Old.md", .data = valid_poem },
        .{ .path = "haikus/A bad.md", .data = "---\nid: haikus/Target\n---\n# malformed collision\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const base_out = try std.fmt.allocPrint(a, "{s}/out-base", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, base_out, null, &.{"--fail-on=none"}));

    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/haikus/Old.md", .{content}));
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/New.md", .{content}),
        .data = valid_poem,
    });
    const current_out = try std.fmt.allocPrint(a, "{s}/out-current", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, current_out, try std.fmt.allocPrint(a, "{s}/report.json", .{base_out}), &.{"--fail-on=none"}));

    const v1_changes = try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{current_out}));
    try std.testing.expectEqual(@as(usize, 0), v1_changes.len);
    const v2_changes = try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.v2.json", .{current_out}));
    try std.testing.expectEqual(@as(usize, 0), v2_changes.len);
}

test "malformed explicit id collision is not a canonical target participant" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const root = try tmpPath(a, tmp, "malformed-target-participant-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/Need.md", .data = "# Need\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/Target.md", .data = "# Target\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/bad path.md", .data = "---\nid: haikus/Target\n---\n# malformed collision\n" },
    });
    const policy_json = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{\"haikus/Need\":\"haikus/Target\"}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const v2_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{out_dir}), a);
    var v2 = try std.json.parseFromSlice(std.json.Value, a, v2_bytes, .{});
    var found = false;
    var target_count: usize = 0;
    for (v2.value.object.get("exceptions").?.array.items) |e| {
        if (!util.eql(e.object.get("rule_id").?.string, "mapping_target_not_source")) continue;
        if (!util.eql(e.object.get("subject").?.string, "haikus/Need")) continue;
        found = true;
        for (e.object.get("participants").?.array.items) |participant| {
            if (!util.eql(participant.object.get("role").?.string, "target")) continue;
            target_count += 1;
            try std.testing.expectEqualStrings("haikus/Target", participant.object.get("id").?.string);
            if (participant.object.get("source_path")) |path| {
                try std.testing.expect(!util.eql(path.string, "haikus/bad path.md"));
            }
        }
    }
    try std.testing.expect(found);
    try std.testing.expectEqual(@as(usize, 1), target_count);
}

const DuplicateClaimVariant = enum {
    source_relation,
    poem_relation,
    exact_mapping,
    parent,
};

fn runDuplicateClaimScenario(io: std.Io, a: std.mem.Allocator, root: []const u8, variant: DuplicateClaimVariant) !audit_mod.Audit {
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    const source_md = if (variant == .source_relation)
        "---\nrelations: [relates_to=haikus/Poem]\n---\n# One\n"
    else
        "# One\n";
    const poem = switch (variant) {
        .poem_relation => "---\nrelations: [relates_to=lorelog/Source]\n---\n# Poem\n\none\ntwo\nthree\n",
        .parent => "---\nparent: lorelog/Source\n---\n# Poem\n\none\ntwo\nthree\n",
        else => "# Poem\n\none\ntwo\nthree\n",
    };
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Source.md", .data = source_md },
        .{ .path = "lorelog/Source.mdx", .data = "# Two\n" },
        .{ .path = "haikus/Poem.md", .data = poem },
    });
    const policy_json = if (variant == .exact_mapping)
        "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {\"haikus/Poem\": \"lorelog/Source\"}}"
    else
        "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {}}";
    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, policy_json);
    return audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, policy_json),
    });
}

fn poemAlignment(audit: *const audit_mod.Audit) audit_mod.AlignmentStatus {
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, "haikus/Poem.md")) return rec.alignment.?;
    }
    unreachable;
}

test "duplicate source ids do not validate multiple coverage owners" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    // A reverse relation is physical evidence authored by exactly one file.
    // It may cover that claimant, but must never also cover the distinct
    // duplicate that merely shares the same canonical id string.
    const rel_root = try tmpPath(a, tmp, "dup-reverse-relation-root");
    var rel_audit = try runDuplicateClaimScenario(io, a, rel_root, .source_relation);
    try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&rel_audit, "duplicate_id"));
    try std.testing.expect(poemAlignment(&rel_audit) == .mapped);
    try std.testing.expect(coverageForPath(&rel_audit, "lorelog/Source.md").? == .present_substantive);
    try std.testing.expect(coverageForPath(&rel_audit, "lorelog/Source.mdx").? == .missing);

    // References that name the duplicated id are ambiguous. They resolve to
    // two distinct physical owners, so the poem is duplicate_mapping and no
    // source receives substantive coverage from the ambiguous claim.
    const variants = [_]DuplicateClaimVariant{ .poem_relation, .exact_mapping, .parent };
    for (variants, 0..) |variant, i| {
        const root = try tmpPath(a, tmp, try std.fmt.allocPrint(a, "dup-ambiguous-{d}-root", .{i}));
        var audit = try runDuplicateClaimScenario(io, a, root, variant);
        try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&audit, "duplicate_id"));
        try std.testing.expect(poemAlignment(&audit) == .duplicate_mapping);
        try std.testing.expect(coverageForPath(&audit, "lorelog/Source.md").? == .ambiguous_mapping);
        try std.testing.expect(coverageForPath(&audit, "lorelog/Source.mdx").? == .ambiguous_mapping);
        for (audit.records) |rec| {
            if (rec.kind == .source) {
                for (rec.coverage_classes) |cls| try std.testing.expect(cls != .present_substantive);
            }
        }
    }
}

fn scanExceptionTotal(io: std.Io, a: std.mem.Allocator, out_dir: []const u8) !usize {
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    return parsed.value.object.get("exceptions").?.array.items.len;
}

fn runParsedAudit(io: std.Io, a: std.mem.Allocator, root: []const u8, policy_json: []const u8) !audit_mod.Audit {
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, policy_json);
    return audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, policy_json),
    });
}

fn alignmentForPath(audit: *const audit_mod.Audit, source_path: []const u8) ?audit_mod.AlignmentStatus {
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, source_path)) return rec.alignment;
    }
    return null;
}

fn coverageForPathType(audit: *const audit_mod.Audit, source_path: []const u8, type_name: []const u8) ?audit_mod.CoverageClass {
    for (audit.records) |rec| {
        if (!util.eql(rec.source_path, source_path)) continue;
        for (rec.coverage_types, rec.coverage_classes) |t, cls| {
            if (util.eql(t, type_name)) return cls;
        }
    }
    return null;
}

test "record-authored exception scope survives canonical path prefix collision" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "origin-scoped-malformed-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Bad.md", .data = "---\nid: bad%value\n---\n# Bad\n" },
        .{ .path = "other/OK.md", .data = "---\nid: lorelog/Bad.md/child\n---\n# OK\n" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);

    const lorelog_out = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, lorelog_out, null, &.{"--collection=lorelog"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, lorelog_out, "malformed_record"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptionTotal(io, a, lorelog_out));

    const other_out = try std.fmt.allocPrint(a, "{s}/out-other", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, other_out, null, &.{"--collection=other"}));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, other_out, "malformed_record"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptionTotal(io, a, other_out));
}

test "ambiguous poem identities never validate reverse relations or exact keys" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const base_policy = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\", \"limerick\"]}, \"poetry_collections\": {\"haikus\": \"haiku\", \"limericks\": \"limerick\"}, \"exact_mappings\": {}}";
    const exact_policy = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\", \"limerick\"]}, \"poetry_collections\": {\"haikus\": \"haiku\", \"limericks\": \"limerick\"}, \"exact_mappings\": {\"haikus/Poem\": \"lorelog/Src\"}}";
    for (0..2) |variant| {
        const root = try tmpPath(a, tmp, try std.fmt.allocPrint(a, "ambiguous-poem-key-{d}-root", .{variant}));
        const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
        const reverse = variant == 0;
        try makeTree(io, a, content, &.{
            .{ .path = "lorelog/Src.md", .data = if (reverse) "---\nrelations: [relates_to=haikus/Poem]\n---\n# Source\n" else "# Source\n" },
            .{ .path = "haikus/Poem.md", .data = "# Haiku\n\none\ntwo\nthree\n" },
            .{ .path = "limericks/Poem.md", .data = "---\nid: haikus/Poem\n---\n# Limerick\n\none\ntwo\nthree\nfour\nfive\n" },
        });
        var audit = try runParsedAudit(io, a, root, if (reverse) base_policy else exact_policy);
        try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&audit, "duplicate_id"));
        try std.testing.expect(countAuditExceptions(&audit, "ambiguous_mapping") >= 1);
        try std.testing.expect(alignmentForPath(&audit, "haikus/Poem.md").? == .ambiguous);
        try std.testing.expect(alignmentForPath(&audit, "limericks/Poem.md").? == .ambiguous);
        try std.testing.expect(coverageForPathType(&audit, "lorelog/Src.md", "haiku").? == .ambiguous_mapping);
        try std.testing.expect(coverageForPathType(&audit, "lorelog/Src.md", "limerick").? == .ambiguous_mapping);
        for (audit.records) |rec| {
            if (rec.kind == .source) {
                for (rec.coverage_classes) |cls| try std.testing.expect(cls != .present_substantive);
            }
        }
    }
}

test "ambiguous owner identities never validate parent relation or policy targets" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }

    const base_policy = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {}}";
    const exact_policy = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {\"haikus/Poem\": \"lorelog/Source\"}}";
    for (0..3) |variant| {
        const root = try tmpPath(a, tmp, try std.fmt.allocPrint(a, "ambiguous-owner-{d}-root", .{variant}));
        const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
        const poem_data = switch (variant) {
            0 => "---\nparent: lorelog/Source\n---\n# Haiku\n\none\ntwo\nthree\n",
            1 => "---\nrelations: [relates_to=lorelog/Source]\n---\n# Haiku\n\none\ntwo\nthree\n",
            else => "# Haiku\n\none\ntwo\nthree\n",
        };
        try makeTree(io, a, content, &.{
            .{ .path = "lorelog/Source.md", .data = "# Source\n" },
            .{ .path = "other/Shadow.md", .data = "---\nid: lorelog/Source\n---\n# Shadow\n" },
            .{ .path = "haikus/Poem.md", .data = poem_data },
        });
        var audit = try runParsedAudit(io, a, root, if (variant == 2) exact_policy else base_policy);
        try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&audit, "duplicate_id"));
        try std.testing.expect(countAuditExceptions(&audit, "ambiguous_mapping") >= 1);
        try std.testing.expect(alignmentForPath(&audit, "haikus/Poem.md").? == .ambiguous);
        try std.testing.expect(coverageForPathType(&audit, "lorelog/Source.md", "haiku").? == .ambiguous_mapping);
        try std.testing.expect(coverageForPathType(&audit, "lorelog/Source.md", "haiku").? != .present_substantive);
    }
}

test "valid evidence maps without validating ambiguous claims to other sources" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "mixed-valid-ambiguous-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Valid.md", .data = "# Valid\n" },
        .{ .path = "lorelog/Other.md", .data = "---\nrelations: [relates_to=haikus/Poem]\n---\n# Other\n" },
        .{ .path = "haikus/Poem.md", .data = "---\nparent: lorelog/Valid\n---\n# Haiku\n\none\ntwo\nthree\n" },
        .{ .path = "limericks/Poem.md", .data = "---\nid: haikus/Poem\n---\n# Limerick\n\none\ntwo\nthree\nfour\nfive\n" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\", \"limerick\"]}, \"poetry_collections\": {\"haikus\": \"haiku\", \"limericks\": \"limerick\"}, \"exact_mappings\": {}}";
    var audit = try runParsedAudit(io, a, root, policy_json);
    try std.testing.expect(alignmentForPath(&audit, "haikus/Poem.md").? == .mapped);
    try std.testing.expect(alignmentForPath(&audit, "limericks/Poem.md").? == .ambiguous);
    try std.testing.expect(coverageForPathType(&audit, "lorelog/Valid.md", "haiku").? == .present_substantive);
    try std.testing.expect(coverageForPathType(&audit, "lorelog/Other.md", "haiku").? == .ambiguous_mapping);
    try std.testing.expect(coverageForPathType(&audit, "lorelog/Other.md", "limerick").? == .ambiguous_mapping);
}

fn deltaChanges(io: std.Io, a: std.mem.Allocator, report_path: []const u8) ![]std.json.Value {
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), report_path, a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    return parsed.value.object.get("delta").?.object.get("changes").?.array.items;
}

test "filtered deltas suppress globally duplicated canonical identities" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "filtered-duplicate-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Source.md", .data = "# Source\n" },
        .{ .path = "haikus/Poem.md", .data = "# Haiku\n\none\ntwo\nthree\n" },
        .{ .path = "other/Dupe.md", .data = "---\nid: haikus/Poem\n---\n# Duplicate\n" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {\"haikus/Poem\": \"lorelog/Source\"}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);
    const baseline_out = try std.fmt.allocPrint(a, "{s}/out-baseline", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, baseline_out, null, &.{ "--collection=lorelog", "--fail-on=none" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, baseline_out, "duplicate_id"));

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/Poem.md", .{content}), .data = "# Haiku\n\none\ntwo\nthree\n\nfour\nfive\nsix\n" });
    const current_out = try std.fmt.allocPrint(a, "{s}/out-current", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, current_out, try std.fmt.allocPrint(a, "{s}/report.json", .{baseline_out}), &.{ "--collection=lorelog", "--fail-on=none" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, current_out, "duplicate_id"));

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{current_out}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const changes = parsed.value.object.get("delta").?.object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 0), changes.len);
}

test "legacy overloaded duplicate id does not suppress a unique poem verse delta" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "legacy-overloaded-duplicate-delta-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "shared/Owner.md", .data = "# Owner\n" },
        .{ .path = "shared/Shadow.md", .data = "---\nid: shared/Owner\n---\n# Shadow\n" },
        .{ .path = "haikus/Poem.md", .data = "---\nparent: shared/Owner\n---\n# Haiku\n\none\ntwo\nthree\n\nfour\nfive\nsix\n" },
    });
    const policy_json = "{\"schema_version\":1,\"eligible_collections\":{\"shared\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);
    const digest = try util.sha256Hex(a, policy_json);
    const previous_json = try std.fmt.allocPrint(a,
        \\{{"format_id":"boris-content-audit","schema_version":1,"mode":"poetry","source_root_label":"content","policy_digest":"{s}","collection_filter":[],"exceptions":[{{"kind":"duplicate_id","severity":"structural","record_id":"haikus/Poem","detail":"parent resolves to multiple source records with the same canonical id"}},{{"kind":"duplicate_id","severity":"structural","record_id":"shared/Owner","detail":"canonical id shared/Owner appears more than once"}}],"records":[{{"id":"haikus/Poem","kind":"poetry","collection":"haikus","source_path":"haikus/Poem.md","status":null,"poetry_type":"haiku","alignment":"ambiguous","owner":null,"evidence":[],"verse_units":1,"placeholder_units":0,"substantive_units":1,"malformed_units":0,"density_in_band":false,"coverage":null}},{{"id":"shared/Owner","kind":"source","collection":"shared","source_path":"shared/Owner.md","status":null,"poetry_type":null,"alignment":null,"owner":null,"evidence":[],"verse_units":0,"placeholder_units":0,"substantive_units":0,"malformed_units":0,"density_in_band":false,"coverage":"haiku:missing"}},{{"id":"shared/Owner","kind":"source","collection":"shared","source_path":"shared/Shadow.md","status":null,"poetry_type":null,"alignment":null,"owner":null,"evidence":[],"verse_units":0,"placeholder_units":0,"substantive_units":0,"malformed_units":0,"density_in_band":false,"coverage":"haiku:missing"}}]}}
    , .{digest});
    const previous_path = try std.fmt.allocPrint(a, "{s}/previous.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = previous_path, .data = previous_json });

    const current_out = try std.fmt.allocPrint(a, "{s}/out-current", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, current_out, previous_path, &.{"--fail-on=none"}));
    try expectIncludesOneToTwoVerseDelta(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{current_out}));
}

test "filtered deltas suppress duplicates whose participants are all outside scope" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const policy_json = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
    const scoped_args = &.{ "--collection=lorelog", "--fail-on=none" };
    const unique_row = "---\nid: shared/Page\n---\n# One\n";
    const duplicate_one = "---\nid: shared/Page\n---\n# One\n";
    const duplicate_two = "---\nid: shared/Page\n---\n# Two\n";

    const fwd_root = try tmpPath(a, tmp, "filtered-outside-duplicates-forward-root");
    const fwd_content = try std.fmt.allocPrint(a, "{s}/content", .{fwd_root});
    try makeTree(io, a, fwd_content, &.{
        .{ .path = "lorelog/One.md", .data = unique_row },
    });
    const fwd_policy = try writePolicyJson(io, a, fwd_root, policy_json);
    const fwd_base = try std.fmt.allocPrint(a, "{s}/out-base", .{fwd_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, fwd_root, fwd_policy, fwd_base, null, scoped_args));
    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/lorelog/One.md", .{fwd_content}));
    try makeTree(io, a, fwd_content, &.{
        .{ .path = "notes/One.md", .data = duplicate_one },
        .{ .path = "notes/Two.md", .data = duplicate_two },
    });
    const fwd_cur = try std.fmt.allocPrint(a, "{s}/out-current", .{fwd_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, fwd_root, fwd_policy, fwd_cur, try std.fmt.allocPrint(a, "{s}/report.json", .{fwd_base}), scoped_args));
    try std.testing.expectEqual(@as(usize, 0), (try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{fwd_cur}))).len);

    const rev_root = try tmpPath(a, tmp, "filtered-outside-duplicates-reverse-root");
    const rev_content = try std.fmt.allocPrint(a, "{s}/content", .{rev_root});
    try makeTree(io, a, rev_content, &.{
        .{ .path = "notes/One.md", .data = duplicate_one },
        .{ .path = "notes/Two.md", .data = duplicate_two },
    });
    const rev_policy = try writePolicyJson(io, a, rev_root, policy_json);
    const rev_base = try std.fmt.allocPrint(a, "{s}/out-base", .{rev_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, rev_root, rev_policy, rev_base, null, scoped_args));
    const base_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{rev_base}), a);
    var base_parsed = try std.json.parseFromSlice(std.json.Value, a, base_bytes, .{});
    const duplicate_ids = base_parsed.value.object.get("identity").?.object.get("duplicate_canonical_ids").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), duplicate_ids.len);
    try std.testing.expectEqualStrings("shared/Page", duplicate_ids[0].string);
    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/notes/One.md", .{rev_content}));
    try std.Io.Dir.cwd().deleteFile(io, try std.fmt.allocPrint(a, "{s}/notes/Two.md", .{rev_content}));
    try makeTree(io, a, rev_content, &.{
        .{ .path = "lorelog/One.md", .data = unique_row },
    });
    const rev_cur = try std.fmt.allocPrint(a, "{s}/out-current", .{rev_root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, rev_root, rev_policy, rev_cur, try std.fmt.allocPrint(a, "{s}/report.json", .{rev_base}), scoped_args));
    try std.testing.expectEqual(@as(usize, 0), (try deltaChanges(io, a, try std.fmt.allocPrint(a, "{s}/report.json", .{rev_cur}))).len);
}

test "duplicating a non-poetry reverse relation target does not fail the poetry gate" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "non-poetry-reverse-target-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Source.md", .data = "---\nrelations: [relates_to=notes/Target]\n---\n# Source\n" },
        .{ .path = "notes/Target.md", .data = "# Target\n" },
        .{ .path = "notes/Target.mdx", .data = "# Target MDX\n" },
    });
    const policy_json = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);
    const out = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out, null, &.{ "--collection=lorelog", "--fail-on=structural" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out, "ambiguous_mapping"));
}

test "identical ambiguous candidate sets are agreement not mapping disagreement" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "same-ambiguous-candidates-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Owner.md", .data = "# Owner\n" },
        .{ .path = "lorelog/Shadow.md", .data = "---\nid: lorelog/Owner\n---\n# Shadow\n" },
        .{ .path = "haikus/Poem.md", .data = "---\nparent: lorelog/Owner\nrelations: [relates_to=lorelog/Owner]\n---\n# Haiku\n\none\ntwo\nthree\n" },
    });
    const policy_json = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
    var audit = try runParsedAudit(io, a, root, policy_json);
    try std.testing.expect(alignmentForPath(&audit, "haikus/Poem.md").? == .ambiguous);
    try std.testing.expectEqual(@as(usize, 0), countAuditExceptions(&audit, "mapping_disagreement"));
    try std.testing.expectEqual(@as(usize, 0), countAuditExceptions(&audit, "duplicate_mapping"));

    const distinct_root = try tmpPath(a, tmp, "distinct-candidates-still-disagree-root");
    const distinct_content = try std.fmt.allocPrint(a, "{s}/content", .{distinct_root});
    try makeTree(io, a, distinct_content, &.{
        .{ .path = "lorelog/First.md", .data = "# First\n" },
        .{ .path = "lorelog/Second.md", .data = "# Second\n" },
        .{ .path = "haikus/Poem.md", .data = "---\nparent: lorelog/First\nrelations: [relates_to=lorelog/Second]\n---\n# Haiku\n\none\ntwo\nthree\n" },
    });
    var distinct_audit = try runParsedAudit(io, a, distinct_root, policy_json);
    try std.testing.expect(alignmentForPath(&distinct_audit, "haikus/Poem.md").? == .mapping_disagreement);
    try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&distinct_audit, "mapping_disagreement"));
}

test "duplicate participant scope does not leak record-authored dead references" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "duplicate-dead-reference-scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/First.md", .data = "---\nrelations: [relates_to=missing/Target]\n---\n# First\n" },
        .{ .path = "other/Second.md", .data = "---\nid: lorelog/First\n---\n# Second\n" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"], \"other\": [\"haiku\"]}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);

    const other_out = try std.fmt.allocPrint(a, "{s}/out-other", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, other_out, null, &.{"--collection=other"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, other_out, "duplicate_id"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, other_out, "dead_reference"));

    const lorelog_out = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, lorelog_out, null, &.{"--collection=lorelog"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, lorelog_out, "duplicate_id"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, lorelog_out, "dead_reference"));
}

test "discovery skips reserved trees and non-regular files" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "discovery-contract-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "includes/bad path.mdx", .data = "# include fragment, never a page\n" },
        .{ .path = "lorelog/Source.assets/snippet.mdx", .data = "# asset tree, never a page\n" },
        .{ .path = "lorelog/Visible.md", .data = "# Visible\n" },
        .{ .path = "guides/includes/Allowed.md", .data = "# nested includes are ordinary pages\n" },
    });

    // A FIFO with a page suffix is not a regular file. Discovery must ignore
    // it by type rather than opening it (opening it for reading would block).
    const have_fifo = @import("builtin").os.tag != .windows and std.process.can_spawn;
    if (have_fifo) {
        const fifo_path = try std.fmt.allocPrint(a, "{s}/guides/pipe.mdx", .{content});
        const result = try std.process.run(a, io, .{ .argv = &.{ "mkfifo", fifo_path } });
        switch (result.term) {
            .exited => |status| try std.testing.expectEqual(@as(u8, 0), status),
            else => return error.TestUnexpectedResult,
        }
    }

    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    const policy = try policy_mod.parse(a, bare_policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root}),
        .content_root_abs = content,
        .policy = policy,
        .policy_digest = try util.sha256Hex(a, bare_policy),
    });

    try std.testing.expectEqual(@as(usize, 2), audit.records.len);
    var saw_visible = false;
    var saw_nested_include = false;
    for (audit.records) |rec| {
        if (util.eql(rec.source_path, "lorelog/Visible.md")) saw_visible = true;
        if (util.eql(rec.source_path, "guides/includes/Allowed.md")) saw_nested_include = true;
        try std.testing.expect(std.mem.indexOf(u8, rec.source_path, ".assets/") == null);
        try std.testing.expect(!util.eql(rec.source_path, "includes/bad path.mdx"));
        try std.testing.expect(!util.eql(rec.source_path, "guides/pipe.mdx"));
    }
    try std.testing.expect(saw_visible);
    try std.testing.expect(saw_nested_include);
    try std.testing.expectEqual(@as(usize, @intFromBool(have_fifo)), audit.exceptions.len);
    if (have_fifo) {
        const e = audit.exceptions[0];
        try std.testing.expectEqualStrings("skipped_entry", e.kind);
        try std.testing.expectEqual(audit_mod.Severity.info, e.severity);
        try std.testing.expectEqualStrings("guides/pipe.mdx", e.record_id);
        try std.testing.expectEqualStrings("non-regular file (named_pipe) skipped; discovery reads regular files only", e.detail);
    }
}

test "oversized source file is classified oversized and not analyzed" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "oversize-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-huge.md", .data = "" },
    });
    // Replace the haiku with a file larger than max_source_bytes (1 MiB + 1).
    const big = try a.alloc(u8, frontmatter_mod.max_source_bytes + 1);
    @memset(big, 'x');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/haikus/hai-huge.md", .{content}), .data = big });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    // The oversized record is malformed (structural), never parsed as verse.
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 1), code);
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const malformed = parsed.value.object.get("totals").?.object.get("malformed_records").?.integer;
    try std.testing.expectEqual(@as(i64, 1), malformed);
    const vt = parsed.value.object.get("verse_totals").?.array.items;
    for (vt) |row| {
        try std.testing.expectEqual(@as(i64, 0), row.object.get("verse_units").?.integer);
    }
}

test "usage errors exit 2" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = runTool(io, a, &.{ "boris-content-audit", "--mode=poetry", "--root=.", "--content-root=content" });
    try std.testing.expectEqual(@as(u8, 2), c); // missing --out
    try std.testing.expectEqual(@as(u8, 2), runTool(io, a, &.{ "boris-content-audit", "--bogus", "--help" }));
    try std.testing.expect((try cli.parseOptions(a, &.{ "boris-content-audit", "--help", "--bogus" })).help);
}

test "help example output path has no symlinked ancestor on macOS" {
    try std.testing.expect(std.mem.indexOf(u8, cli.help_text, "--out=./poetry-audit") != null);
    try std.testing.expect(std.mem.indexOf(u8, cli.help_text, "--out=/tmp") == null);
}

fn scanExceptions(io: std.Io, a: std.mem.Allocator, out_dir: []const u8, kind: []const u8) !usize {
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const exceptions = parsed.value.object.get("exceptions").?.array.items;
    var count: usize = 0;
    for (exceptions) |e| {
        if (util.eql(e.object.get("kind").?.string, kind)) count += 1;
    }
    return count;
}

fn markdownEvidenceStringForTest(a: std.mem.Allocator, md: []const u8, kind: []const u8, label: []const u8) ![]const u8 {
    const heading = try std.fmt.allocPrint(a, "### `{s}`", .{kind});
    const heading_pos = std.mem.indexOf(u8, md, heading) orelse return error.MissingMarkdownExceptionHeading;
    const label_text = try std.fmt.allocPrint(a, "{s} (JSON string):", .{label});
    const after_heading = md[heading_pos..];
    const label_pos = std.mem.indexOf(u8, after_heading, label_text) orelse return error.MissingMarkdownEvidenceLabel;
    const rest = after_heading[label_pos + label_text.len ..];

    var lines = std.mem.splitScalar(u8, rest, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "```")) continue;
        const json_line = lines.next() orelse return error.MissingMarkdownEvidenceJson;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, json_line, .{});
        return parsed.value.string;
    }
    return error.MissingMarkdownEvidenceFence;
}

fn expectMarkdownExceptionMatchesJson(io: std.Io, a: std.mem.Allocator, out_dir: []const u8, md: []const u8, kind: []const u8) !void {
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const exceptions = parsed.value.object.get("exceptions").?.array.items;
    for (exceptions) |e| {
        if (!util.eql(e.object.get("kind").?.string, kind)) continue;
        try std.testing.expectEqualStrings(e.object.get("record_id").?.string, try markdownEvidenceStringForTest(a, md, kind, "Record ID"));
        try std.testing.expectEqualStrings(e.object.get("detail").?.string, try markdownEvidenceStringForTest(a, md, kind, "Detail"));
        return;
    }
    return error.MissingJsonException;
}

test "stale mapping key and non-source mapping target are structural" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "stale-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/hai-200.md", .data = "---\nid: haikus/HAI-200\nparent: lorelog/LLG-100\ntitle: B\n---\n# B\n\na\nb\nc\n" },
    });
    // GHOST key does not exist (stale); HAI-200 maps to HAI-100 which exists
    // but is a poetry record, not a source (impossible mapping).
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"haikus/HAI-100": "lorelog/LLG-100", "haikus/GHOST": "lorelog/LLG-100", "haikus/HAI-200": "haikus/HAI-100"}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 1), code); // structural gate fails
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "mapping_target_not_source"));
    // Valid evidence still resolves the owner: HAI-100 stays mapped.
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const records = parsed.value.object.get("records").?.array.items;
    var hai100_alignment: []const u8 = "";
    for (records) |rv| {
        const id = rv.object.get("id").?.string;
        if (util.eql(id, "haikus/HAI-100")) hai100_alignment = rv.object.get("alignment").?.string;
    }
    try std.testing.expectEqualStrings("mapped", hai100_alignment);
}

test "filtered report retains stale exact mapping key for in-scope owner" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "stale-filter-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"], "mascots": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"haikus/HAI-GHOST": "lorelog/LLG-100"}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{ "--fail-on=structural", "--format=all" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "stale_exact_mapping_key"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "stale_exact_mapping_key"));
    const md_lorelog = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_lorelog}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_lorelog, "stale_exact_mapping_key") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_lorelog, "haikus/HAI-GHOST") != null);
    const html_lorelog = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_lorelog}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_lorelog, "stale_exact_mapping_key") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_lorelog, "haikus/HAI-GHOST") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_lorelog, "records physically located in the selected collections") != null);
    const index_lorelog = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/index.html", .{out_lorelog}), a);
    try std.testing.expect(std.mem.indexOf(u8, index_lorelog, "records physically located in the selected collections") != null);
    const json_lorelog = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_lorelog}), a);
    try std.testing.expect(std.mem.indexOf(u8, json_lorelog, "records physically located in the selected collections") != null);

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--format=all", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "stale_exact_mapping_key"));
    const md_mascots = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_mascots}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_mascots, "stale_exact_mapping_key") == null);
    const html_mascots = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_mascots}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_mascots, "stale_exact_mapping_key") == null);
}

test "duplicate exact mapping populations stay ambiguous and scoped by key or target" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "duplicate-exact-mapping-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Src.md", .data = "# Source\n" },
        .{ .path = "haikus/Dupe.md", .data = "# Haiku\n\none\ntwo\nthree\n" },
        .{ .path = "limericks/Shadow.md", .data = "---\nid: haikus/Dupe\n---\n# Limerick\n\none\ntwo\nthree\nfour\nfive\n" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\", \"limerick\"], \"mascots\": []}, \"poetry_collections\": {\"haikus\": \"haiku\", \"limericks\": \"limerick\"}, \"exact_mappings\": {\"haikus/Dupe\": \"lorelog/Src\"}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);

    var audit = try runParsedAudit(io, a, root, policy_json);
    try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&audit, "duplicate_id"));
    try std.testing.expectEqual(@as(usize, 1), countAuditExceptions(&audit, "ambiguous_mapping"));
    try std.testing.expect(alignmentForPath(&audit, "haikus/Dupe.md").? == .ambiguous);
    try std.testing.expect(alignmentForPath(&audit, "limericks/Shadow.md").? == .ambiguous);
    try std.testing.expect(coverageForPathType(&audit, "lorelog/Src.md", "haiku").? == .ambiguous_mapping);
    try std.testing.expect(coverageForPathType(&audit, "lorelog/Src.md", "limerick").? == .ambiguous_mapping);

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "ambiguous_mapping"));

    const out_haikus = try std.fmt.allocPrint(a, "{s}/out-haikus", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_haikus, null, &.{ "--fail-on=structural", "--collection=haikus" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_haikus, "ambiguous_mapping"));

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "ambiguous_mapping"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "duplicate_id"));
}

test "malformed records do not satisfy exact keys but resolved targets retain stale findings" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "malformed-exact-key-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/Src.md", .data = "# Source\n" },
        .{ .path = "haikus/Ghost.md", .data = "# Bad\n\n\xff" },
    });
    const policy_json = "{\"schema_version\": 1, \"eligible_collections\": {\"lorelog\": [\"haiku\"], \"mascots\": []}, \"poetry_collections\": {\"haikus\": \"haiku\"}, \"exact_mappings\": {\"haikus/Ghost\": \"lorelog/Src\"}}";
    const policy_path = try writePolicyJson(io, a, root, policy_json);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{"--fail-on=structural"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "malformed_record"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "malformed_record"));

    const out_haikus = try std.fmt.allocPrint(a, "{s}/out-haikus", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_haikus, null, &.{ "--fail-on=structural", "--collection=haikus" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_haikus, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_haikus, "malformed_record"));

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "malformed_record"));
}

test "unresolved exact mapping target does not scope by path prefix" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "stale-unresolved-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"haikus/www.example.com/HAI-[GHOST](notes):smile:$x^2$  NEXT\nLINE ": "lorelog/user@example.com/[MISSING](notes):smile:$x^2$  NEXT\nLINE "}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{ "--fail-on=structural", "--format=all" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "missing_policy_target"));
    const md_all = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_all}), a);
    try expectMarkdownExceptionMatchesJson(io, a, out_all, md_all, "stale_exact_mapping_key");
    try expectMarkdownExceptionMatchesJson(io, a, out_all, md_all, "missing_policy_target");

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "missing_policy_target"));
}

test "markdown exception evidence ascii escapes unicode" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "unicode-evidence-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"haikus/cafe\u0301": "lorelog/LLG-100", "haikus/caf\u00e9": "lorelog/LLG-100", "haikus/a\u007fb": "lorelog/LLG-100", "haikus/ab": "lorelog/LLG-100", "haikus/a\rb": "lorelog/LLG-100", "haikus/a\nb": "lorelog/LLG-100", "haikus/a b": "lorelog/LLG-100", "haikus/a  b": "lorelog/LLG-100", "haikus/a   b": "lorelog/LLG-100"}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{ "--fail-on=structural", "--format=all" }));
    try std.testing.expectEqual(@as(usize, 9), try scanExceptions(io, a, out_all, "stale_exact_mapping_key"));
    const md_all = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_all}), a);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/cafe\\u0301\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/caf\\u00e9\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/a\\u007fb\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/ab\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/a\\rb\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, md_all, "\"haikus/a\\nb\"") != null);

    const html_all = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_all}), a);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "&quot;haikus/a\\rb&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "&quot;haikus/a\\nb&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "<td class=\"evidence\"><code>&quot;haikus/a b&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "<td class=\"evidence\"><code>&quot;haikus/a  b&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "<td class=\"evidence\"><code>&quot;haikus/a   b&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, html_all, "\r") == null);
    const css_all = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/audit.css", .{out_all}), a);
    try std.testing.expect(std.mem.indexOf(u8, css_all, "td.evidence") != null);
    try std.testing.expect(std.mem.indexOf(u8, css_all, "white-space: pre-wrap") != null);
}

test "canonical json escaping preserves valid utf8 and escapes invalid bytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try util.appendJsonString(&buf, a, "lorelog/\xff.md");
    try std.testing.expectEqualStrings("\"lorelog/\\udcff.md\"", buf.items);

    buf.clearRetainingCapacity();
    try util.appendJsonString(&buf, a, "lorelog/\xc3\xbf.md");
    try std.testing.expectEqualStrings("\"lorelog/\xc3\xbf.md\"", buf.items);
}

test "json evidence escaping distinguishes invalid bytes from unicode" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try util.appendJsonEvidenceString(&buf, a, "lorelog/\xff.md");
    try std.testing.expectEqualStrings("\"lorelog/\\udcff.md\"", buf.items);

    buf.clearRetainingCapacity();
    try util.appendJsonEvidenceString(&buf, a, "lorelog/\xc3\xbf.md");
    try std.testing.expectEqualStrings("\"lorelog/\\u00ff.md\"", buf.items);
}

test "emitted surrogateescape report is accepted and identity metadata is validated" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "surrogate-prev-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "lorelog/dup-a.md", .data = "---\nid: lorelog/DUP\nparent: lorelog\nstatus: published\n---\n# A\n" },
        .{ .path = "lorelog/dup-b.md", .data = "---\nid: lorelog/DUP\nparent: lorelog\nstatus: published\n---\n# B\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const filter = try std.fmt.allocPrint(a, "--collection=bad{s}", .{"\xff"});
    const out_base = try std.fmt.allocPrint(a, "{s}/out-base", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_base, null, &.{ filter, "--fail-on=none" }));

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_base}), a);
    try std.testing.expect(std.mem.indexOf(u8, json_bytes, "bad\\udcff") != null);

    const prev = try std.fmt.allocPrint(a, "{s}/report.json", .{out_base});
    const out_delta = try std.fmt.allocPrint(a, "{s}/out-delta", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_delta, prev, &.{ filter, "--fail-on=none" }));
    const delta_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_delta}), a);
    try std.testing.expect(std.mem.indexOf(u8, delta_bytes, "\"delta\": {\"present\": true") != null);

    // The compatibility loader must decode surrogateescape strings before the
    // schema-v1 identity metadata validator runs. Keep the invalid-byte
    // collection filter intact, corrupt only the identity completeness token
    // (both spellings are six bytes), and require strict rejection.
    const marker = "\"completeness\": \"global\"";
    const marker_pos = std.mem.indexOf(u8, json_bytes, marker) orelse return error.MissingIdentityMetadata;
    const mutated = try a.dupe(u8, json_bytes);
    const value_pos = marker_pos + marker.len - "global".len;
    @memcpy(mutated[value_pos .. value_pos + "global".len], "scoped");
    const mutated_prev = try std.fmt.allocPrint(a, "{s}/previous-invalid-identity.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = mutated_prev, .data = mutated });
    const out_invalid_identity = try std.fmt.allocPrint(a, "{s}/out-invalid-identity", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_invalid_identity, mutated_prev, &.{ filter, "--fail-on=none" }));
}

test "non-utf8 collection bytes are valid reversible text in markdown and html" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "nonutf8-filter-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const filter = try std.fmt.allocPrint(a, "--collection=bad{s}", .{"\xff"});
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{filter}));

    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_dir}), a);
    try std.testing.expect(std.unicode.utf8ValidateSlice(md));
    try std.testing.expect(std.mem.indexOf(u8, md, "bad\\udcff") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "\xff") == null);

    const pages = [_][]const u8{ "index.html", "coverage.html", "density.html", "alignment.html", "exceptions.html", "changes.html" };
    for (pages) |page| {
        const html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/{s}", .{ out_dir, page }), a);
        try std.testing.expect(std.unicode.utf8ValidateSlice(html));
        try std.testing.expect(std.mem.indexOf(u8, html, "\xff") == null);
    }
    const index = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/index.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, index, "bad\\udcff") != null);
}

test "html alignment escapes non-utf8 source path bytes" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const site_path = try tmpPath(a, tmp, "site");
    try std.Io.Dir.cwd().createDirPath(io, site_path);
    var site_dir = try std.Io.Dir.cwd().openDir(io, site_path, .{});
    defer site_dir.close(io);

    const records = try a.alloc(audit_mod.Record, 1);
    records[0] = .{
        .id = null,
        .collection = "haikus",
        .source_path = "haikus/bad\xff.md",
        .kind = .poetry,
        .poetry_type = "haiku",
        .malformed_reason = .invalid_utf8,
        .alignment = .malformed_record,
    };
    const audit: audit_mod.Audit = .{
        .records = records,
        .policy = .{},
        .policy_digest = "",
        .source_root_label = "content",
        .source_revision = null,
    };
    try report_html.emitAll(a, &audit, &.{}, site_dir, io);

    const pages = [_][]const u8{ "index.html", "coverage.html", "density.html", "alignment.html", "exceptions.html", "changes.html" };
    for (pages) |page| {
        const html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ site_path, page }), a);
        try std.testing.expect(std.unicode.utf8ValidateSlice(html));
        try std.testing.expect(std.mem.indexOf(u8, html, "\xff") == null);
    }
    const alignment = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/alignment.html", .{site_path}), a);
    try std.testing.expect(std.mem.indexOf(u8, alignment, "haikus/bad\\udcff.md") != null);
}

test "whitespace-distinct machine values use reversible rendered escapes" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "identity-space-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{ "--fail-on=none", "--collection=bad x", "--collection=bad  x", "--collection=bad   x" }));

    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_dir}), a);
    try std.testing.expect(std.unicode.utf8ValidateSlice(md));
    try std.testing.expect(std.mem.indexOf(u8, md, "bad\\u0020x") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "bad\\u0020\\u0020x") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "bad\\u0020\\u0020\\u0020x") != null);

    const html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/index.html", .{out_dir}), a);
    try std.testing.expect(std.unicode.utf8ValidateSlice(html));
    try std.testing.expect(std.mem.indexOf(u8, html, "bad\\u0020x") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "bad\\u0020\\u0020x") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "bad\\u0020\\u0020\\u0020x") != null);
}

test "control-byte machine identities remain distinct in markdown and html" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "identity-control-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/nul.md", .data = "---\nid: haikus/P\x00B\ntitle: Nul\n---\n# Nul\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/plain.md", .data = "---\nid: haikus/PB\ntitle: Plain\n---\n# Plain\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/P\\u0000B") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/PB") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/P\x00B") == null);

    const html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/alignment.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/P\\u0000B") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/PB") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/P\x00B") == null);
}

test "unicode normalization forms remain distinct in machine identity display" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "identity-normalization-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "haikus/nfd.md", .data = "---\nid: haikus/cafe\xcc\x81\ntitle: NFD\n---\n# NFD\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/nfc.md", .data = "---\nid: haikus/caf\xc3\xa9\ntitle: NFC\n---\n# NFC\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--fail-on=none"}));

    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/cafe\\u0301") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/caf\\u00e9") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/cafe\xcc\x81") == null);
    try std.testing.expect(std.mem.indexOf(u8, md, "haikus/caf\xc3\xa9") == null);

    const html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/alignment.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/cafe\\u0301") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/caf\\u00e9") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/cafe\xcc\x81") == null);
    try std.testing.expect(std.mem.indexOf(u8, html, "haikus/caf\xc3\xa9") == null);
}

test "exception scope uses the originating record before path fallback" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "exception-origin-scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/mapped.md", .data = "---\nid: haikus/H-IN\nparent: lorelog/LLG-100\nx_legacy: true\ntitle: In\n---\n# In\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/wrong-prefix.md", .data = "---\nid: lorelog/H-OUT\nparent: lorelog/MISSING\ntitle: Out\n---\n# Out\n\none\ntwo\nthree\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{ "--fail-on=structural", "--format=all" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "missing_target"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "legacy_field"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "missing_target"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "legacy_field"));
}

test "canonical id containing another path prefix does not capture exception scope" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "shadow-path-scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/shadow.md", .data = "---\nid: lorelog/L\nparent: lorelog\nstatus: published\n---\n# L\n" },
        .{ .path = "haikus/trigger.md", .data = "---\nid: lorelog/shadow.md/child\nparent: lorelog/MISSING\ntitle: Trigger\n---\n# Trigger\n\none\ntwo\nthree\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_haikus = try std.fmt.allocPrint(a, "{s}/out-haikus", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_haikus, null, &.{ "--fail-on=structural", "--format=all", "--collection=haikus" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_haikus, "missing_target"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "missing_target"));
}

test "record-specific findings do not leak through duplicate ids" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "duplicate-origin-scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/source.md", .data = "---\nid: shared/ID\nparent: lorelog\nstatus: published\nrelations: [relates_to=missing/ID]\n---\n# L\n" },
        .{ .path = "mascots/source.md", .data = "---\nid: shared/ID\nparent: mascots\nstatus: published\n---\n# M\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"], "mascots": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--format=all", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_mascots, "duplicate_id"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "dead_reference"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "duplicate_id"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "dead_reference"));
}

test "collection role overlap scopes by policy collection" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "overlap-scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "mascots/record.md", .data = "---\nid: lorelog\nparent: mascots\nstatus: published\n---\n# Record\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"], "mascots": ["haiku"]}, "poetry_collections": {"lorelog": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_lorelog, "collection_role_overlap"));

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--format=all", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "collection_role_overlap"));
}

test "absent exact mapping keys do not scope by key path prefix" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "stale-key-prefix-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "mascots/mas-100.md", .data = "---\nid: mascots/MAS-100\nparent: mascots\nstatus: published\n---\n# M\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"], "mascots": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {"lorelog/GHOST": "lorelog/MISSING", "lorelog/GHOST-MAS": "mascots/MAS-100"}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);

    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_all, null, &.{ "--fail-on=structural", "--format=all" }));
    try std.testing.expectEqual(@as(usize, 2), try scanExceptions(io, a, out_all, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_all, "missing_policy_target"));

    const out_lorelog = try std.fmt.allocPrint(a, "{s}/out-lorelog", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_lorelog, null, &.{ "--fail-on=structural", "--format=all", "--collection=lorelog" }));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_lorelog, "missing_policy_target"));

    const out_mascots = try std.fmt.allocPrint(a, "{s}/out-mascots", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_mascots, null, &.{ "--fail-on=structural", "--format=all", "--collection=mascots" }));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_mascots, "stale_exact_mapping_key"));
    try std.testing.expectEqual(@as(usize, 0), try scanExceptions(io, a, out_mascots, "missing_policy_target"));
}

test "valid evidence plus one dead evidence target resolves owner and fails the structural gate" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "dead-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\nrelations: [relates_to=lorelog/LLG-999]\n---\n# A\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, one_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    // The dead relation is a structural finding even though the parent edge
    // resolves the owner: the run fails its structural gate.
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "missing_target"));
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const alignment_records = parsed.value.object.get("alignment").?.object.get("records").?.array.items;
    var hai100_status: []const u8 = "";
    for (alignment_records) |rv| {
        if (util.eql(rv.object.get("id").?.string, "haikus/HAI-100")) hai100_status = rv.object.get("status").?.string;
    }
    try std.testing.expectEqualStrings("mapped", hai100_status);
    // Coverage still resolved from the valid evidence. one_policy declares
    // three eligible types, so find the haiku row by type name.
    const cov = parsed.value.object.get("coverage_by_collection").?.array.items;
    var haiku_substantive: i64 = -1;
    for (cov) |row| {
        if (util.eql(row.object.get("type").?.string, "haiku")) haiku_substantive = row.object.get("present_substantive").?.integer;
    }
    try std.testing.expectEqual(@as(i64, 1), haiku_substantive);
}

test "duplicate source/type poetry companions are ambiguous and structural" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "dup-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/hai-100b.md", .data = "---\nid: haikus/HAI-100B\nparent: lorelog/LLG-100\ntitle: B\n---\n# B\n\na\nb\nc\n" },
    });
    // Both haiku records claim lorelog/LLG-100 via their parent edge: the
    // source/type coverage must be ambiguous, never the first record.
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku"]}, "poetry_collections": {"haikus": "haiku"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 1), code); // duplicate_coverage is structural
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "duplicate_coverage"));
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const rows = parsed.value.object.get("coverage_by_collection").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), rows[0].object.get("ambiguous_mapping").?.integer);
    try std.testing.expectEqual(@as(i64, 0), rows[0].object.get("present_substantive").?.integer);
}

test "unsupported poetry type is not counted and is structural" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "sonnet-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "sonnets/son-100.md", .data = "---\nid: sonnets/SON-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\nline one\nline two\nline three\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["sonnet"]}, "poetry_collections": {"sonnets": "sonnet"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    // Unsupported shape is structural; the poem-like lines are never counted
    // as paragraph units and never grant substantive coverage.
    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "unregistered_poetry_shape"));
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const vt = parsed.value.object.get("verse_totals").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), vt[0].object.get("records").?.integer);
    try std.testing.expectEqual(@as(i64, 0), vt[0].object.get("verse_units").?.integer);
    try std.testing.expectEqual(@as(i64, 0), vt[0].object.get("substantive_units").?.integer);
    try std.testing.expectEqual(@as(i64, 1), vt[0].object.get("malformed_units").?.integer);
    const rows = parsed.value.object.get("coverage_by_collection").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), rows[0].object.get("malformed").?.integer);
}

const ReportOverrides = struct {
    format_id: ?[]const u8 = null,
    schema_version: ?i64 = null,
    mode: ?[]const u8 = null,
    source_root_label: ?[]const u8 = null,
    remove_policy_digest: bool = false,
    collection_filter: ?[]const []const u8 = null,
};

fn writeMutatedReport(io: std.Io, a: std.mem.Allocator, src: []const u8, out: []const u8, overrides: ReportOverrides) !void {
    const bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), src, a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{});
    if (overrides.format_id) |v| try parsed.value.object.put(a, "format_id", .{ .string = v });
    if (overrides.schema_version) |v| try parsed.value.object.put(a, "schema_version", .{ .integer = v });
    if (overrides.mode) |v| try parsed.value.object.put(a, "mode", .{ .string = v });
    if (overrides.source_root_label) |v| try parsed.value.object.put(a, "source_root_label", .{ .string = v });
    if (overrides.remove_policy_digest) _ = parsed.value.object.orderedRemove("policy_digest");
    if (overrides.collection_filter) |cols| {
        var items = std.json.Array.init(a);
        for (cols) |c| try items.append(.{ .string = c });
        try parsed.value.object.put(a, "collection_filter", .{ .array = items });
    }
    const out_bytes = try std.json.Stringify.valueAlloc(a, parsed.value, .{});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = out, .data = out_bytes });
}

test "delta compatibility is strict across format, schema, mode, root, digest, filter" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "strict-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, one_policy);
    const out_base = try std.fmt.allocPrint(a, "{s}/out-base", .{root});
    const code_base = try runAudit(io, a, root, policy_path, out_base, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code_base);
    const prev = try std.fmt.allocPrint(a, "{s}/report.json", .{out_base});

    // Unmutated previous report still compares (sanity).
    const out_ok = try std.fmt.allocPrint(a, "{s}/out-ok", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_ok, prev, &.{}));

    var case: usize = 0;
    const cases = [_]ReportOverrides{
        .{ .format_id = "not-boris-content-audit" },
        .{ .schema_version = 2 },
        .{ .mode = "filed" },
        .{ .source_root_label = "src" },
        .{ .remove_policy_digest = true },
        .{ .collection_filter = &.{"lorelog"} },
    };
    for (cases) |overrides| {
        const mut = try std.fmt.allocPrint(a, "{s}/mut-{d}.json", .{ root, case });
        const out_mut = try std.fmt.allocPrint(a, "{s}/out-mut-{d}", .{ root, case });
        case += 1;
        try writeMutatedReport(io, a, prev, mut, overrides);
        try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_mut, mut, &.{}));
    }
}

test "mixed collection filtering is scoped consistently" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "scope-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "mascots/msc-100.md", .data = "---\nid: mascots/MSC-100\nparent: mascots\nstatus: published\n---\n# M\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/hai-200.md", .data = "---\nid: haikus/HAI-200\nparent: mascots/MSC-100\ntitle: B\n---\n# B\n\na\nb\nc\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: lorelog/LLG-100\ntitle: L\n---\n# L\n\na\na\nb\na\na\n" },
        .{ .path = "limericks/lim-200.md", .data = "---\nid: limericks/LIM-200\nparent: mascots/MSC-100\ntitle: L2\n---\n# L2\n\n1\n2\n3\n4\n5\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku", "limerick"], "mascots": ["haiku", "limerick"]}, "poetry_collections": {"haikus": "haiku", "limericks": "limerick"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_scoped = try std.fmt.allocPrint(a, "{s}/out-scoped", .{root});
    const code = try runAudit(io, a, root, policy_path, out_scoped, null, &.{"--collection=lorelog"});
    try std.testing.expectEqual(@as(u8, 0), code);

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_scoped}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const totals = parsed.value.object.get("totals").?.object;
    try std.testing.expectEqual(@as(i64, 3), totals.get("records_discovered").?.integer); // LLG-100 + HAI-100 + LIM-100
    try std.testing.expectEqual(@as(i64, 1), totals.get("source_records").?.integer);
    try std.testing.expectEqual(@as(i64, 2), totals.get("poetry_records").?.integer);
    try std.testing.expectEqual(@as(i64, 0), totals.get("excluded_records").?.integer); // scoped, not global
    // Verse totals are scoped: one haiku and one limerick record.
    const vt = parsed.value.object.get("verse_totals").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), vt[0].object.get("records").?.integer);
    try std.testing.expectEqual(@as(i64, 1), vt[1].object.get("records").?.integer);
    // Coverage rows only for lorelog.
    const rows = parsed.value.object.get("coverage_by_collection").?.array.items;
    for (rows) |row| try std.testing.expectEqualStrings("lorelog", row.object.get("collection").?.string);
    // Alignment records only for the two mapped lorelog poems.
    const align_records = parsed.value.object.get("alignment").?.object.get("records").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), align_records.len);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("alignment").?.object.get("counts").?.object.get("mapped").?.integer);
    // Per-record output is scoped too.
    const records = parsed.value.object.get("records").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), records.len);
    // Scope is labeled explicitly.
    const scope = parsed.value.object.get("scope").?.object;
    try std.testing.expectEqualStrings("source_collection_and_mapped_poetry", scope.get("type").?.string);
    try std.testing.expectEqualStrings("scoped", scope.get("totals").?.string);

    // A delta against an unfiltered previous report must be rejected: the two
    // runs are not the same population.
    const out_all = try std.fmt.allocPrint(a, "{s}/out-all", .{root});
    const code_all = try runAudit(io, a, root, policy_path, out_all, null, &.{});
    try std.testing.expectEqual(@as(u8, 0), code_all);
    const prev_all = try std.fmt.allocPrint(a, "{s}/report.json", .{out_all});
    const out_mixed = try std.fmt.allocPrint(a, "{s}/out-mixed", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_mixed, prev_all, &.{"--collection=lorelog"}));

    // Collection-filter semantics are a set: argument order must not change
    // the population. A previous report filtered with the same names in a
    // different order still compares.
    const out_both_ab = try std.fmt.allocPrint(a, "{s}/out-both-ab", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_both_ab, null, &.{ "--collection=lorelog", "--collection=mascots" }));
    const prev_ab = try std.fmt.allocPrint(a, "{s}/report.json", .{out_both_ab});
    const out_both_ba = try std.fmt.allocPrint(a, "{s}/out-both-ba", .{root});
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_both_ba, prev_ab, &.{ "--collection=mascots", "--collection=lorelog" }));
    // A genuinely different set still mismatches.
    const out_both_lonly = try std.fmt.allocPrint(a, "{s}/out-both-lonly", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_both_lonly, prev_ab, &.{"--collection=lorelog"}));
}

test "output symlink refusal is consistent across absolute/relative root and out" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "symout-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    // External directory with a precious file; root/link -> external is a
    // symlink that the output path must never traverse.
    const external = try std.fmt.allocPrint(a, "{s}/external", .{root});
    try makeTree(io, a, external, &.{.{ .path = "precious.txt", .data = "keep me" }});
    try std.Io.Dir.cwd().symLink(io, "external", try std.fmt.allocPrint(a, "{s}/link", .{root}), .{ .is_directory = true });
    const policy_path = try writePolicyJson(io, a, root, bare_policy);

    const cwd_abs = try getCwdAlloc(io, a);
    const root_abs = try std.fmt.allocPrint(a, "{s}/{s}", .{ cwd_abs, root });
    const policy_abs = try std.fmt.allocPrint(a, "{s}/{s}", .{ cwd_abs, policy_path });

    // The same symlinked output target expressed four ways: absolute/relative
    // root crossed with absolute/relative out.
    const out_rel = try std.fmt.allocPrint(a, "{s}/link/out", .{root});
    const out_abs = try std.fmt.allocPrint(a, "{s}/link/out", .{root_abs});
    const cases = [_][2][]const u8{
        .{ root, out_rel }, // relative root + relative out
        .{ root, out_abs }, // relative root + absolute out
        .{ root_abs, out_rel }, // absolute root + relative out
        .{ root_abs, out_abs }, // absolute root + absolute out
    };
    for (cases) |c| {
        const code = try runAudit(io, a, c[0], policy_abs, c[1], null, &.{});
        try std.testing.expectEqual(@as(u8, 3), code);
        // Every unrelated file survives: the external precious file is intact.
        const precious = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/precious.txt", .{external}), a);
        try std.testing.expectEqualStrings("keep me", precious);
    }
    // Nothing was ever written through the symlink: external has no report.
    const leaked = std.Io.Dir.cwd().statFile(io, try std.fmt.allocPrint(a, "{s}/report.json", .{external}), .{});
    try std.testing.expectError(error.FileNotFound, leaked);
}

test "reproduction command never echoes absolute host paths" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "repro-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: haikus\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
    });
    const policy_path = try writePolicyJson(io, a, root, one_policy);
    const cwd_abs = try getCwdAlloc(io, a);
    const root_abs = try std.fmt.allocPrint(a, "{s}/{s}", .{ cwd_abs, root });
    const policy_abs = try std.fmt.allocPrint(a, "{s}/{s}", .{ cwd_abs, policy_path });
    const out_abs = try std.fmt.allocPrint(a, "{s}/out", .{root_abs});

    const code = try runAudit(io, a, root_abs, policy_abs, out_abs, null, &.{"--revision=rev-abc"});
    try std.testing.expectEqual(@as(u8, 0), code);

    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_abs}), a);
    // Stable placeholders, never the caller's absolute host paths.
    try std.testing.expect(std.mem.indexOf(u8, md, "--root=<project-root>") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "--policy=<policy-file>") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "--out=<output-dir>") != null);
    // Explicit revision and semantic options are preserved.
    try std.testing.expect(std.mem.indexOf(u8, md, "--revision=rev-abc") != null);
    // No absolute fixture, home, temporary, or policy path anywhere.
    try std.testing.expect(std.mem.indexOf(u8, md, cwd_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, md, root_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, md, policy_abs) == null);

    const json = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_abs}), a);
    try std.testing.expect(std.mem.indexOf(u8, json, cwd_abs) == null);
    try std.testing.expect(std.mem.indexOf(u8, json, policy_abs) == null);

    const index_html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/index.html", .{out_abs}), a);
    try std.testing.expect(std.mem.indexOf(u8, index_html, cwd_abs) == null);
    const exc_html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_abs}), a);
    try std.testing.expect(std.mem.indexOf(u8, exc_html, cwd_abs) == null);
}

test "oversized density band values are a malformed policy (exit 4)" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "overband-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
    });
    // 4294967296 is one above the u32 range: the policy is malformed and the
    // run must fail with exit 4 (never trap, truncate, or silently accept).
    const bad_policy = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"density_bands\":{\"haiku\":[4294967296]}}";
    const policy_path = try writePolicyJson(io, a, root, bad_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 4), code);
}

test "reproduction command values survive as exactly one shell argument" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Adversarial caller-controlled values: spaces, single quotes, dollar
    // signs, backticks, and shell metacharacters — plus one plain value that
    // must stay raw and byte-identical.
    var options: cli.Options = .{};
    options.content_root = "content dir";
    options.source_revision = "rev '$tag' $dollar `tick`;|&(x)*?[]{}";
    options.collections = &.{ "zeta", "a b c", "o'brien", "d$ir" };
    options.format = .json;
    options.fail_on = .policy;
    options.policy_path = "policy.json";
    options.previous_report_path = "previous.json";

    const cmd = try buildRepro(a, &options);
    defer a.free(cmd);

    // Plain values stay raw (no quoting), exactly as before this change.
    try std.testing.expect(std.mem.indexOf(u8, cmd, "--collection=zeta") != null);

    // The `<...>` placeholders are redirection operators to a POSIX shell, so
    // for the round-trip parse they are substituted with plain tokens — the
    // same step a human performs when reproducing the command. The
    // substitution cannot collide with the values under test: any caller
    // value containing '<' or '>' is single-quoted and never matches the raw
    // placeholder text.
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(a);
    try script.appendSlice(a, "set -- ");
    try script.appendSlice(a, cmd);
    try script.appendSlice(a, "\nfor arg in \"$@\"; do printf '%s\\0' \"$arg\"; done\n");
    const script_text = try shellSubPlaceholders(a, script.items);
    defer a.free(script_text);

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const script_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/repro-args.sh", .{tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = script_path, .data = script_text });

    const result = try std.process.run(a, io, .{
        .argv = &.{ "/bin/sh", script_path },
        .stdout_limit = .limited64(1 << 20),
        .stderr_limit = .limited64(1 << 20),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    try std.testing.expectEqual(@as(u8, 0), switch (result.term) {
        .exited => |code| code,
        else => 255,
    });

    // The shell must have run cleanly (no diagnostics, no redirection errors).
    try std.testing.expectEqual(@as(usize, 0), result.stderr.len);

    const args = try splitNulArgs(a, result.stdout);
    defer a.free(args);

    // Exactly 14 arguments: program, --mode, --root, --content-root,
    // --policy, --previous-report, --out, --revision, 4x --collection,
    // --format, --fail-on.
    // A count check proves no word — placeholder or value — ever split into
    // two arguments.
    try std.testing.expectEqual(@as(usize, 14), args.len);
    try std.testing.expect(hasArg(args, "--previous-report=PREVIOUS_REPORT"));

    // Every caller-controlled option value must survive as exactly one shell
    // argument with its exact bytes.
    try std.testing.expect(hasArg(args, "--content-root=content dir"));
    try std.testing.expect(hasArg(args, "--revision=rev '$tag' $dollar `tick`;|&(x)*?[]{}"));
    try std.testing.expect(hasArg(args, "--collection=zeta"));
    try std.testing.expect(hasArg(args, "--collection=a b c"));
    try std.testing.expect(hasArg(args, "--collection=o'brien"));
    try std.testing.expect(hasArg(args, "--collection=d$ir"));
    // Format and fail-on modes are preserved as single arguments.
    try std.testing.expect(hasArg(args, "--format=json"));
    try std.testing.expect(hasArg(args, "--fail-on=policy"));
    // No value leaked across an argument boundary.
    try std.testing.expect(!hasArg(args, "--content-root=content"));
    try std.testing.expect(!hasArg(args, "dir"));
}

/// Replace every occurrence of `from` with `to` (used only by tests).
fn replaceAll(a: std.mem.Allocator, s: []const u8, from: []const u8, to: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var rest = s;
    while (std.mem.indexOf(u8, rest, from)) |idx| {
        try out.appendSlice(a, rest[0..idx]);
        try out.appendSlice(a, to);
        rest = rest[idx + from.len ..];
    }
    try out.appendSlice(a, rest);
    return try out.toOwnedSlice(a);
}

/// Substitute the three stable placeholders with plain tokens so the emitted
/// reproduction command can be handed to a real POSIX shell for argument
/// parsing (the raw `<...>` placeholders would be read as redirections).
fn shellSubPlaceholders(a: std.mem.Allocator, cmd: []const u8) ![]u8 {
    const project_root_replaced = try replaceAll(a, cmd, "<project-root>", "PROJECT_ROOT");
    defer a.free(project_root_replaced);
    const policy_file_replaced = try replaceAll(a, project_root_replaced, "<policy-file>", "POLICY_FILE");
    defer a.free(policy_file_replaced);
    const previous_report_replaced = try replaceAll(a, policy_file_replaced, "<previous-report>", "PREVIOUS_REPORT");
    defer a.free(previous_report_replaced);
    return replaceAll(a, previous_report_replaced, "<output-dir>", "OUTPUT_DIR");
}

/// Split NUL-separated bytes into a slice of arguments (used only by tests).
fn splitNulArgs(a: std.mem.Allocator, out: []const u8) ![][]const u8 {
    var args: std.ArrayList([]const u8) = .empty;
    errdefer args.deinit(a);
    var it = std.mem.splitScalar(u8, out, 0);
    while (it.next()) |piece| {
        if (piece.len > 0) try args.append(a, piece);
    }
    return try args.toOwnedSlice(a);
}

fn hasArg(args: [][]const u8, want: []const u8) bool {
    for (args) |arg| {
        if (util.eql(arg, want)) return true;
    }
    return false;
}

test "placeholder substitution frees every intermediate buffer" {
    // The testing allocator has an effective free and detects both leaks and
    // double frees, so this regression test fails if shellSubPlaceholders ever
    // regresses to freeing through a reassigned local (the arena allocator
    // used elsewhere masks that ownership error).
    const a = std.testing.allocator;
    const cmd = "boris-content-audit --root=<project-root> --policy=<policy-file> --out=<output-dir>";
    const out = try shellSubPlaceholders(a, cmd);
    defer a.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "<project-root>") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "<policy-file>") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "<output-dir>") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "--root=PROJECT_ROOT") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "--policy=POLICY_FILE") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "--out=OUTPUT_DIR") != null);
}

test "reversed collection filter order produces byte-identical output" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "canon-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "mascots/msc-100.md", .data = "---\nid: mascots/MSC-100\nparent: mascots\nstatus: published\n---\n# M\n" },
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/hai-200.md", .data = "---\nid: haikus/HAI-200\nparent: mascots/MSC-100\ntitle: B\n---\n# B\n\na\nb\nc\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: lorelog/LLG-100\ntitle: L\n---\n# L\n\na\na\nb\na\na\n" },
        .{ .path = "limericks/lim-200.md", .data = "---\nid: limericks/LIM-200\nparent: mascots/MSC-100\ntitle: L2\n---\n# L2\n\n1\n2\n3\n4\n5\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku", "limerick"], "mascots": ["haiku", "limerick"]}, "poetry_collections": {"haikus": "haiku", "limericks": "limerick"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_ab = try std.fmt.allocPrint(a, "{s}/out-ab", .{root});
    const out_ba = try std.fmt.allocPrint(a, "{s}/out-ba", .{root});
    const out_dup = try std.fmt.allocPrint(a, "{s}/out-dup", .{root});

    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_ab, null, &.{ "--collection=lorelog", "--collection=mascots" }));
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_ba, null, &.{ "--collection=mascots", "--collection=lorelog" }));
    // Duplicated values deduplicate to the same canonical filter.
    try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, out_dup, null, &.{ "--collection=lorelog", "--collection=mascots", "--collection=lorelog" }));

    const rels = [_][]const u8{ "report.json", "report.v2.json", "REPORT.md", "site/index.html", "site/coverage.html", "site/density.html", "site/alignment.html", "site/exceptions.html", "site/changes.html" };
    for (rels) |rel| {
        const b_ab = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ out_ab, rel }), a);
        const b_ba = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ out_ba, rel }), a);
        const b_dup = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ out_dup, rel }), a);
        try std.testing.expectEqualStrings(b_ab, b_ba);
        try std.testing.expectEqualStrings(b_ab, b_dup);
    }
    // The emitted filter is the canonical, sorted list.
    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_ab}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const filter = parsed.value.object.get("collection_filter").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), filter.len);
    try std.testing.expectEqualStrings("lorelog", filter[0].string);
    try std.testing.expectEqualStrings("mascots", filter[1].string);
}

test "filtered terminal summary counts match report.json scoped totals" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "sum-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "mascots/msc-100.md", .data = "---\nid: mascots/MSC-100\nparent: mascots\nstatus: published\n---\n# M\n" },
        // A source collection with no mapped poetry at all (empty scoped
        // poetry population).
        .{ .path = "notes/nte-100.md", .data = "---\nid: notes/NTE-100\nparent: notes\nstatus: published\n---\n# N\n" },
        // Poetry physically in haikus but mapped to a lorelog source: with
        // source_collection_and_mapped_poetry scoping it must be counted in
        // the lorelog filter (never physically excluded).
        .{ .path = "haikus/hai-100.md", .data = "---\nid: haikus/HAI-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\none\ntwo\nthree\n" },
        .{ .path = "haikus/hai-200.md", .data = "---\nid: haikus/HAI-200\nparent: mascots/MSC-100\ntitle: B\n---\n# B\n\na\nb\nc\n" },
        .{ .path = "limericks/lim-100.md", .data = "---\nid: limericks/LIM-100\nparent: lorelog/LLG-100\ntitle: L\n---\n# L\n\na\na\nb\na\na\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["haiku", "limerick"], "mascots": ["haiku"], "notes": ["haiku"]}, "poetry_collections": {"haikus": "haiku", "limericks": "limerick"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{"--collection=lorelog"});
    try std.testing.expectEqual(@as(u8, 0), code);

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});
    const totals = parsed.value.object.get("totals").?.object;
    const expected_source = totals.get("source_records").?.integer;
    const expected_poetry = totals.get("poetry_records").?.integer;
    const expected_exceptions = parsed.value.object.get("exceptions").?.array.items.len;
    // report.json says: lorelog source + the two poems mapped to it (HAI-100,
    // LIM-100) even though they live in haikus/limericks physically.
    try std.testing.expectEqual(@as(i64, 1), expected_source);
    try std.testing.expectEqual(@as(i64, 2), expected_poetry);

    // countFindings is exactly what the terminal summary prints; it must use
    // the same scoped population as report.json.
    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    var policy_obj = try policy_mod.parse(a, policy);
    const audit = try audit_mod.run(io, a, root_dir, .{
        .root_dir = root,
        .content_root = "content",
        .out_dir = out_dir,
        .content_root_abs = try std.fmt.allocPrint(a, "{s}/content", .{root}),
        .out_abs = out_dir,
        .policy = policy_obj,
        .policy_digest = try util.sha256Hex(a, policy),
    });
    const f = countFindings(&audit, &.{"lorelog"});
    try std.testing.expectEqual(@as(usize, @intCast(expected_source)), f.source_count);
    try std.testing.expectEqual(@as(usize, @intCast(expected_poetry)), f.poetry_count);
    try std.testing.expectEqual(expected_exceptions, f.exceptions);
    _ = &policy_obj;

    // Empty scoped poetry population: the notes source collection has no
    // mapped poetry, so both the summary and report.json report zero poetry
    // records for it.
    const out_empty = try std.fmt.allocPrint(a, "{s}/out-empty", .{root});
    const code_empty = try runAudit(io, a, root, policy_path, out_empty, null, &.{"--collection=notes"});
    try std.testing.expectEqual(@as(u8, 0), code_empty);
    const json_empty = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_empty}), a);
    var parsed_empty = try std.json.parseFromSlice(std.json.Value, a, json_empty, .{});
    const totals_empty = parsed_empty.value.object.get("totals").?.object;
    try std.testing.expectEqual(@as(i64, 1), totals_empty.get("source_records").?.integer);
    try std.testing.expectEqual(@as(i64, 0), totals_empty.get("poetry_records").?.integer);
    const f_empty = countFindings(&audit, &.{"notes"});
    try std.testing.expectEqual(@as(usize, 1), f_empty.source_count);
    try std.testing.expectEqual(@as(usize, 0), f_empty.poetry_count);
}

test "unsupported-shape accounting is consistent across every report surface" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "cons-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg-100.md", .data = "---\nid: lorelog/LLG-100\nparent: lorelog\nstatus: published\n---\n# 100\n" },
        .{ .path = "sonnets/son-100.md", .data = "---\nid: sonnets/SON-100\nparent: lorelog/LLG-100\ntitle: A\n---\n# A\n\nline one\nline two\nline three\n" },
    });
    const policy =
        \\{"schema_version": 1, "eligible_collections": {"lorelog": ["sonnet"]}, "poetry_collections": {"sonnets": "sonnet"}, "exact_mappings": {}}
    ;
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    const code = try runAudit(io, a, root, policy_path, out_dir, null, &.{});
    try std.testing.expectEqual(@as(u8, 1), code); // unregistered shape is structural

    const json_bytes = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json_bytes, .{});

    // Recalculate aggregates from per-record rows: malformed_units sums and
    // alignment counts must agree with verse_totals, totals, and alignment.
    const records = parsed.value.object.get("records").?.array.items;
    var sum_malformed: i64 = 0;
    var sum_verse: i64 = 0;
    var malformed_alignment: i64 = 0;
    var son_units: i64 = -1;
    for (records) |rv| {
        sum_malformed += rv.object.get("malformed_units").?.integer;
        sum_verse += rv.object.get("verse_units").?.integer;
        if (util.eql(rv.object.get("id").?.string, "sonnets/SON-100")) {
            son_units = rv.object.get("malformed_units").?.integer;
            try std.testing.expectEqualStrings("malformed_record", rv.object.get("alignment").?.string);
        }
        if (rv.object.get("alignment")) |av| {
            if (av == .string and util.eql(av.string, "malformed_record")) malformed_alignment += 1;
        }
    }
    try std.testing.expectEqual(@as(i64, 1), sum_malformed); // one malformed/unsupported record
    try std.testing.expectEqual(@as(i64, 0), sum_verse); // zero complete verse units
    try std.testing.expectEqual(@as(i64, 1), son_units); // per-record malformed_units = 1
    // Aggregate verse_totals agrees with the per-record sum.
    const vt = parsed.value.object.get("verse_totals").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), vt[0].object.get("records").?.integer);
    try std.testing.expectEqual(sum_malformed, vt[0].object.get("malformed_units").?.integer);
    try std.testing.expectEqual(sum_verse, vt[0].object.get("verse_units").?.integer);
    // Alignment classification agrees with totals and the exception.
    try std.testing.expectEqual(@as(i64, 1), malformed_alignment);
    try std.testing.expectEqual(malformed_alignment, parsed.value.object.get("alignment").?.object.get("counts").?.object.get("malformed_record").?.integer);
    try std.testing.expectEqual(malformed_alignment, parsed.value.object.get("totals").?.object.get("malformed_records").?.integer);
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "unregistered_poetry_shape"));
    // Coverage is malformed, never substantive.
    const rows = parsed.value.object.get("coverage_by_collection").?.array.items;
    try std.testing.expectEqual(@as(i64, 1), rows[0].object.get("malformed").?.integer);

    // Markdown report: type totals row shows one record, zero verse, one
    // malformed unit; exec summary agrees with report.json totals.
    const md = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/REPORT.md", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, md, "| `sonnet` | 1 | 0 | 0 | 0 | 1 |") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "| Malformed records | 1 |") != null);
    try std.testing.expect(std.mem.indexOf(u8, md, "| Records discovered | 2 |") != null);

    // HTML report: exceptions page and alignment page agree.
    const exc_html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/exceptions.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, exc_html, "unregistered_poetry_shape") != null);
    const align_html = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/site/alignment.html", .{out_dir}), a);
    try std.testing.expect(std.mem.indexOf(u8, align_html, ">malformed_record</th><td>1</td>") != null);
    // The per-status table lists SON-100 as malformed_record.
    try std.testing.expect(std.mem.indexOf(u8, align_html, "sonnets/SON-100") != null);
}

test "ids ending in page extensions are malformed under the current Boris identity contract" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "page-extension-id-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "posts/hello.md", .data = "---\nid: posts/hello.md\nparent: posts\nstatus: published\n---\n# Hello\n" },
    });
    const policy = "{\"schema_version\":1,\"eligible_collections\":{\"posts\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
    const policy_path = try writePolicyJson(io, a, root, policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});

    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_dir, null, &.{"--format=json"}));
    try std.testing.expectEqual(@as(usize, 1), try scanExceptions(io, a, out_dir, "malformed_record"));
}

test "textile and cooklang page families are explicit and reported" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const cases = [_]struct { ext: []const u8, flag: []const u8, family: []const u8 }{
        .{ .ext = ".textile", .flag = "--textile", .family = "textile" },
        .{ .ext = ".cook", .flag = "--cooklang", .family = "cooklang" },
    };
    for (cases, 0..) |case, case_index| {
        var tmp = std.testing.tmpDir(.{});
        defer {
            tmp.dir.close(io);
            tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
            tmp.parent_dir.close(io);
        }
        const root = try tmpPath(a, tmp, try std.fmt.allocPrint(a, "family-{d}-root", .{case_index}));
        const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
        const source_path = try std.fmt.allocPrint(a, "lorelog/item{s}", .{case.ext});
        const poetry_path = try std.fmt.allocPrint(a, "haikus/verse{s}", .{case.ext});
        try makeTree(io, a, content, &.{
            .{ .path = source_path, .data = "---\nid: lorelog/ITEM\nparent: lorelog\nstatus: published\n---\n# Item\n" },
            .{ .path = poetry_path, .data = "---\nid: haikus/VERSE\nparent: lorelog/ITEM\nstatus: published\n---\n# Verse\n\none\ntwo\nthree\n" },
            .{ .path = "lorelog/ignored.md", .data = "---\nid: lorelog/IGNORED\nparent: lorelog\nstatus: published\n---\n# Ignored\n" },
        });
        const policy = "{\"schema_version\":1,\"eligible_collections\":{\"lorelog\":[\"haiku\"]},\"poetry_collections\":{\"haikus\":\"haiku\"},\"exact_mappings\":{}}";
        const policy_path = try writePolicyJson(io, a, root, policy);

        const default_out = try std.fmt.allocPrint(a, "{s}/out-default", .{root});
        try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, default_out, null, &.{"--format=json"}));
        const default_json = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{default_out}), a);
        try std.testing.expect(std.mem.indexOf(u8, default_json, source_path) == null);

        const family_out = try std.fmt.allocPrint(a, "{s}/out-family", .{root});
        try std.testing.expectEqual(@as(u8, 0), try runAudit(io, a, root, policy_path, family_out, null, &.{ "--format=json", case.flag }));
        const family_json = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.v2.json", .{family_out}), a);
        try std.testing.expect(std.mem.indexOf(u8, family_json, source_path) != null);
        try std.testing.expect(std.mem.indexOf(u8, family_json, poetry_path) != null);
        try std.testing.expect(std.mem.indexOf(u8, family_json, "lorelog/ignored.md") == null);
        const family_needle = try std.fmt.allocPrint(a, "\"page_family\": \"{s}\"", .{case.family});
        try std.testing.expect(std.mem.indexOf(u8, family_json, family_needle) != null);

        const v1_json = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{family_out}), a);
        try std.testing.expect(std.mem.indexOf(u8, v1_json, "\"page_family\"") == null);
    }
}

test "textile and cooklang modes are mutually exclusive" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const code = runTool(io, a, &.{ "boris-content-audit", "--textile", "--cooklang" });
    try std.testing.expectEqual(@as(u8, 2), code);
}

test "symlinked auxiliary inputs are contract errors" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "aux-symlink-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{});
    _ = try writePolicyJson(io, a, root, bare_policy);
    const policy_link = try std.fmt.allocPrint(a, "{s}/policy-link.json", .{root});
    try std.Io.Dir.cwd().symLink(io, "policy.json", policy_link, .{});
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_link, out_dir, null, &.{}));

    const real_dir = try std.fmt.allocPrint(a, "{s}/real", .{root});
    _ = try writePolicyJson(io, a, try makeDir(io, real_dir), bare_policy);
    try std.Io.Dir.cwd().symLink(io, "real", try std.fmt.allocPrint(a, "{s}/cfg", .{root}), .{ .is_directory = true });
    const via_ancestor = try std.fmt.allocPrint(a, "{s}/cfg/policy.json", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, via_ancestor, out_dir, null, &.{}));
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, try std.fmt.allocPrint(a, "{s}/policy.json", .{root}), out_dir, via_ancestor, &.{}));
}

fn makeDir(io: std.Io, path: []const u8) ![]const u8 {
    try std.Io.Dir.cwd().createDirPath(io, path);
    return path;
}

test "device fifo directory and oversized auxiliary inputs are contract errors" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "aux-kind-root");
    try makeTree(io, a, try std.fmt.allocPrint(a, "{s}/content", .{root}), &.{});
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});

    var inputs: std.ArrayList([]const u8) = .empty;
    try inputs.append(a, try makeDir(io, try std.fmt.allocPrint(a, "{s}/a-directory", .{root})));
    const oversized = try std.fmt.allocPrint(a, "{s}/oversized.json", .{root});
    const big = try a.alloc(u8, util.max_policy_bytes + 1);
    @memset(big, ' ');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = oversized, .data = big });
    try inputs.append(a, oversized);
    if (@import("builtin").os.tag != .windows and std.process.can_spawn) {
        try inputs.append(a, "/dev/zero");
        const fifo = try std.fmt.allocPrint(a, "{s}/policy.fifo", .{root});
        const result = try std.process.run(a, io, .{ .argv = &.{ "mkfifo", fifo } });
        if (result.term == .exited and result.term.exited == 0) try inputs.append(a, fifo);
    }
    for (inputs.items) |input| {
        try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, input, out_dir, null, &.{}));
        try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_dir, input, &.{}));
    }
}

test "exception accumulation is capped and linear in memory" {
    const io = std.testing.io;
    var counting = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var arena = std.heap.ArenaAllocator.init(counting.allocator());
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "exception-cap-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try std.Io.Dir.cwd().createDirPath(io, try std.fmt.allocPrint(a, "{s}/lorelog", .{content}));
    // Every unknown key is one legacy_field exception: 400 * 31 attempts
    // exceed the cap, which a quadratic accumulator would turn into gigabytes.
    var page: std.ArrayList(u8) = .empty;
    for (0..400) |i| {
        page.clearRetainingCapacity();
        try page.print(a, "---\nid: lorelog/L{d}\n", .{i});
        for (0..frontmatter_mod.max_frontmatter_fields - 1) |k| try page.print(a, "k{d}: v\n", .{k});
        try page.appendSlice(a, "---\n");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/lorelog/l{d}.md", .{ content, i }), .data = page.items });
    }
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 1), try runAudit(io, a, root, policy_path, out_dir, null, &.{ "--format=json", "--fail-on=structural" }));

    const report = try output.readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{out_dir}), a);
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, report, .{});
    const exceptions = parsed.object.get("exceptions").?.array.items;
    try std.testing.expectEqual(audit_mod.max_exceptions, exceptions.len);
    var limit_rows: usize = 0;
    for (exceptions) |e| {
        if (util.eql(e.object.get("kind").?.string, "limit_exceeded")) limit_rows += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), limit_rows);
    try std.testing.expect(counting.allocated_bytes < 256 * 1024 * 1024);
}

test "deeply nested previous reports are contract errors not crashes" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "deep-previous-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{});
    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    var nested: std.ArrayList(u8) = .empty;
    try nested.appendNTimes(a, '[', 200_000);
    try nested.appendNTimes(a, ']', 200_000);
    const previous_path = try std.fmt.allocPrint(a, "{s}/previous.json", .{root});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = previous_path, .data = nested.items });
    const out_dir = try std.fmt.allocPrint(a, "{s}/out", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_dir, previous_path, &.{}));
}

test "unreadable policy and previous-report inputs are contract errors" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const root = try tmpPath(a, tmp, "missing-contract-input-root");
    const content = try std.fmt.allocPrint(a, "{s}/content", .{root});
    try makeTree(io, a, content, &.{
        .{ .path = "lorelog/llg.md", .data = "---\nid: lorelog/LLG\nparent: lorelog\nstatus: published\n---\n" },
    });
    const missing_policy = try std.fmt.allocPrint(a, "{s}/missing-policy.json", .{root});
    const missing_previous = try std.fmt.allocPrint(a, "{s}/missing-previous.json", .{root});
    const out_policy = try std.fmt.allocPrint(a, "{s}/out-policy", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, missing_policy, out_policy, null, &.{}));

    const policy_path = try writePolicyJson(io, a, root, bare_policy);
    const out_previous = try std.fmt.allocPrint(a, "{s}/out-previous", .{root});
    try std.testing.expectEqual(@as(u8, 4), try runAudit(io, a, root, policy_path, out_previous, missing_previous, &.{}));
}

test "build-info document carries release and compile-time revision provenance" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const options = try cli.parseOptions(a, &.{ "boris-content-audit", "--build-info" });
    try std.testing.expect(options.build_info);
    try std.testing.expect(!options.version);

    const line = try buildInfoJson(a);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("boris-content-audit-build-info", obj.get("format").?.string);
    try std.testing.expectEqualStrings("1", obj.get("schemaVersion").?.string);
    try std.testing.expectEqualStrings(util.release_id, obj.get("version").?.string);
    try std.testing.expectEqualStrings(build_info.vcs_revision, obj.get("vcsRevision").?.string);
}

test "help version and build-info are first-query short circuits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const version = try cli.parseOptions(a, &.{ "boris-content-audit", "--version", "--not-a-real-flag" });
    try std.testing.expect(version.version);
    try std.testing.expect(!version.build_info);
    try std.testing.expect(!version.help);

    const build = try cli.parseOptions(a, &.{ "boris-content-audit", "--build-info", "--version" });
    try std.testing.expect(build.build_info);
    try std.testing.expect(!build.version);
    try std.testing.expect(!build.help);

    const help = try cli.parseOptions(a, &.{ "boris-content-audit", "--help", "--build-info" });
    try std.testing.expect(help.help);
    try std.testing.expect(!help.version);
    try std.testing.expect(!help.build_info);
}

test "version flag parses and precedes required-argument validation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const options = try cli.parseOptions(arena.allocator(), &.{ "boris-content-audit", "--version" });
    try std.testing.expect(options.version);
    try std.testing.expect(!options.help);
    const short = try cli.parseOptions(arena.allocator(), &.{ "boris-content-audit", "-V", "--quiet" });
    try std.testing.expect(short.version);
    try std.testing.expectEqualStrings("boris-content-audit/0.2.0", cli.tool_id);
}
