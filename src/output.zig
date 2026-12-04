//! Output ownership and atomic replacement for boris-content-audit.
//!
//! Safety rules implemented here:
//!   - refuse replacing a non-empty unmarked output directory;
//!   - refuse unmarked or stale stage directories;
//!   - validate the ownership marker's **content**, not only its filename;
//!   - refuse deleting an existing backup that is not provably ours;
//!   - stage all output in a sibling temporary directory;
//!   - atomically rename the stage into place (POSIX directory rename);
//!   - on failed publication, restore the previous output reliably and never
//!     silently discard a restoration failure;
//!   - clean temporary stages after failure;
//!   - never write into the audited source tree (the CLI layer refuses
//!     source/output overlap before this module runs).

const std = @import("std");
const util = @import("util.zig");

fn dirIsEmpty(io: std.Io, dir: std.Io.Dir) bool {
    var it = dir.iterate();
    return (it.next(io) catch return false) == null;
}

fn entryKind(io: std.Io, dir: std.Io.Dir, entry: std.Io.Dir.Entry) ?std.Io.File.Kind {
    if (entry.kind != .unknown) return entry.kind;
    const st = dir.statFile(io, entry.name, .{ .follow_symlinks = false }) catch return null;
    return st.kind;
}

fn isExpectedOutputFile(name: []const u8) bool {
    const names = [_][]const u8{
        util.output_owner_marker,
        "report.json",
        "report.v2.json",
        "REPORT.md",
        "findings.v1.json",
        "baseline.v1.json",
        "run-cost.v1.json",
        "scan-conformance.v1.json",
    };
    for (names) |expected| {
        if (util.eql(name, expected)) return true;
    }
    return false;
}

fn isExpectedSiteFile(name: []const u8) bool {
    const names = [_][]const u8{
        "index.html",
        "coverage.html",
        "density.html",
        "alignment.html",
        "exceptions.html",
        "changes.html",
        "audit.css",
    };
    for (names) |expected| {
        if (util.eql(name, expected)) return true;
    }
    return false;
}

fn validateOwnedSite(io: std.Io, site_dir: std.Io.Dir) bool {
    var it = site_dir.iterate();
    while (it.next(io) catch return false) |entry| {
        if (!isExpectedSiteFile(entry.name)) return false;
        if ((entryKind(io, site_dir, entry) orelse return false) != .file) return false;
    }
    return true;
}

/// True when the directory contains only entries this tool can have emitted.
/// The ownership marker is necessary but not sufficient: its bytes are public
/// and can be committed into a malicious tree, so replacement ownership also
/// requires the exact closed set of report artifacts. Every artifact must be
/// a regular file (or the expected `site/` directory), never a symlink or
/// foreign file-kind.
fn validateOwnedTree(io: std.Io, dir: std.Io.Dir) bool {
    if (!validateOwnershipMarker(io, dir)) return false;
    var it = dir.iterate();
    while (it.next(io) catch return false) |entry| {
        if (isExpectedOutputFile(entry.name)) {
            if ((entryKind(io, dir, entry) orelse return false) != .file) return false;
            continue;
        }
        if (util.eql(entry.name, "site")) {
            if ((entryKind(io, dir, entry) orelse return false) != .directory) return false;
            var site_dir = dir.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false }) catch return false;
            const site_valid = validateOwnedSite(io, site_dir);
            site_dir.close(io);
            if (!site_valid) return false;
            continue;
        }
        return false;
    }
    return true;
}

/// True when the directory carries the exact ownership marker: the file
/// exists **and** its bytes equal `util.output_owner_marker_content`. A
/// wrong-name marker, a marker with wrong content, or an unreadable/oversized
/// marker all count as unowned.
fn validateOwnershipMarker(io: std.Io, dir: std.Io.Dir) bool {
    var file = dir.openFile(io, util.output_owner_marker, .{ .follow_symlinks = false, .allow_directory = false }) catch return false;
    defer file.close(io);
    var reader = file.reader(io, &.{});
    const bytes = reader.interface.allocRemaining(std.heap.page_allocator, .limited(util.max_marker_bytes)) catch return false;
    defer std.heap.page_allocator.free(bytes);
    return util.eql(bytes, util.output_owner_marker_content);
}

fn statOrNull(io: std.Io, dir: std.Io.Dir, path: []const u8) !?std.Io.File.Stat {
    return dir.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
}

fn restoreOwnedBackupIfFinalAbsent(io: std.Io, parent: std.Io.Dir, final_name: []const u8) !void {
    if ((try statOrNull(io, parent, final_name)) != null) return;

    const backup_name = try std.fmt.allocPrint(std.heap.page_allocator, "{s}{s}", .{ final_name, util.backup_suffix });
    defer std.heap.page_allocator.free(backup_name);
    const backup_stat = (try statOrNull(io, parent, backup_name)) orelse return;
    if (backup_stat.kind != .directory) return error.RefuseUnownedBackup;

    var backup_dir = parent.openDir(io, backup_name, .{ .iterate = true, .follow_symlinks = false }) catch return error.RefuseUnownedBackup;
    defer backup_dir.close(io);
    if (dirIsEmpty(io, backup_dir)) {
        parent.deleteTree(io, backup_name) catch return error.BackupCleanupFailed;
        return;
    }
    if (!validateOwnedTree(io, backup_dir)) return error.RefuseUnownedBackup;
    // The last publish attempt did not complete. Move the recoverable output
    // back before this run stages anything; publication will then treat it as
    // the ordinary previous output and can restore it again if this publish
    // fails.
    parent.rename(backup_name, parent, final_name, io) catch return error.BackupRestoreFailed;
}

/// Validate the final output entry of `parent`: refuse non-empty directories
/// that do not carry the validated ownership marker. Also clears any leftover
/// owned stage. Every name is a single component resolved against the pinned
/// `parent` descriptor, so no ancestor can be swapped between validation and
/// the renames in `publishOwnedStage`.
/// Every directory checked here is opened with `.iterate = true` because
/// `dirIsEmpty` iterates it (required on Linux; macOS tolerates the missing
/// flag, and the CI lane caught the difference).
pub fn prepareOwnedStage(io: std.Io, parent: std.Io.Dir, final_name: []const u8, stage_name: []const u8) !void {
    // A backup left without a final output is the only surviving copy of the
    // previous report. Restore it before validation/staging; never delete it
    // merely because a later run started.
    try restoreOwnedBackupIfFinalAbsent(io, parent, final_name);

    if ((try statOrNull(io, parent, final_name))) |final_stat| {
        if (final_stat.kind != .directory) return error.RefuseUnownedOutput;
        var final_dir = parent.openDir(io, final_name, .{ .iterate = true, .follow_symlinks = false }) catch return error.RefuseUnownedOutput;
        defer final_dir.close(io);
        if (!dirIsEmpty(io, final_dir) and !validateOwnedTree(io, final_dir)) {
            return error.RefuseUnownedOutput;
        }
    }
    if ((try statOrNull(io, parent, stage_name))) |stage_stat| {
        if (stage_stat.kind != .directory) return error.RefuseUnownedStage;
        var stage_dir = parent.openDir(io, stage_name, .{ .iterate = true, .follow_symlinks = false }) catch return error.RefuseUnownedStage;
        defer stage_dir.close(io);
        if (!dirIsEmpty(io, stage_dir) and !validateOwnedTree(io, stage_dir)) {
            return error.RefuseUnownedStage;
        }
        parent.deleteTree(io, stage_name) catch return error.StageCleanupFailed;
    }
    try parent.createDir(io, stage_name, .default_dir);
}

/// Atomically publish the stage as the final output.
///
/// The backup path is **never** deleted unconditionally: an existing backup is
/// only removed when it is empty or carries the validated ownership marker.
/// An unrelated directory (and its files) at the backup path causes a refusal
/// and survives unchanged.
///
/// On failure the previous output (if any) is moved back from the backup path;
/// a restoration failure is reported as `error.BackupRestoreFailed` and is
/// never silently discarded. The stage is removed after a failed publish.
pub fn publishOwnedStage(io: std.Io, parent: std.Io.Dir, final_name: []const u8, stage_name: []const u8, backup_name: []const u8) !void {
    // A non-directory at the backup path is never ours: `openDir` would fail
    // on a plain file, and the later rename would silently replace it. Refuse
    // any non-directory, symlink, or unreadable entry at the backup path
    // outright. A directory is deleted only after the closed artifact-set
    // validation proves every entry in it is ours.
    if ((try statOrNull(io, parent, backup_name))) |st| {
        if (st.kind != .directory) return error.RefuseUnownedBackup;
        var backup_dir = parent.openDir(io, backup_name, .{ .iterate = true, .follow_symlinks = false }) catch return error.RefuseUnownedBackup;
        defer backup_dir.close(io);
        if (!dirIsEmpty(io, backup_dir) and !validateOwnedTree(io, backup_dir)) {
            return error.RefuseUnownedBackup;
        }
        parent.deleteTree(io, backup_name) catch return error.BackupCleanupFailed;
    }

    // Move the previous final tree aside (only when one exists). Anything
    // other than a directory is a failure closed, not a missing output.
    var moved_previous = false;
    if ((try statOrNull(io, parent, final_name))) |st| {
        if (st.kind != .directory) return error.RefuseUnownedOutput;
        var final_dir = parent.openDir(io, final_name, .{ .follow_symlinks = false }) catch return error.RefuseUnownedOutput;
        final_dir.close(io);
        try parent.rename(final_name, parent, backup_name, io);
        moved_previous = true;
    }

    // Move the stage into place.
    parent.rename(stage_name, parent, final_name, io) catch |err| {
        if (moved_previous) {
            // Restoration failure is surfaced, never discarded: the previous
            // report stays at the backup path (recoverable) and the caller
            // receives an actionable error.
            parent.rename(backup_name, parent, final_name, io) catch return error.BackupRestoreFailed;
        }
        // No previous output to restore: remove the abandoned stage so nothing
        // half-published remains.
        parent.deleteTree(io, stage_name) catch {};
        return err;
    };

    // Success: drop the backup copy (already validated as ours).
    if (moved_previous) {
        parent.deleteTree(io, backup_name) catch return error.BackupCleanupFailed;
    }
}

/// Remove a leftover stage/backup without touching anything else.
pub fn cleanupPath(io: std.Io, parent: std.Io.Dir, name: []const u8) void {
    parent.deleteTree(io, name) catch {};
}

fn ensureParent(io: std.Io, root: std.Io.Dir, rel_path: []const u8) !void {
    if (std.fs.path.dirname(rel_path)) |parent| {
        if (parent.len > 0) try root.createDirPath(io, parent);
    }
}

pub fn writeBytes(io: std.Io, root: std.Io.Dir, rel_path: []const u8, data: []const u8) !void {
    try ensureParent(io, root, rel_path);
    try root.writeFile(io, .{ .sub_path = rel_path, .data = data });
}

pub fn readFileAlloc(io: std.Io, dir: std.Io.Dir, path: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var reader = file.reader(io, &.{});
    return try reader.interface.allocRemaining(allocator, .unlimited);
}

/// Read a caller-supplied contract input without following a symlink at any
/// path component and with a hard byte/file-kind bound. Policy and
/// previous-report paths are external control inputs, not content; unlike
/// content files they must never be able to alias arbitrary host files, block
/// on a FIFO, or panic on a device.
pub fn readAuxInputAlloc(io: std.Io, dir: std.Io.Dir, path: []const u8, allocator: std.mem.Allocator, max_bytes: usize) ![]u8 {
    var parent = util.openDirNoFollow(io, dir, std.fs.path.dirname(path) orelse ".", .{}) catch |err| switch (err) {
        error.SymLinkLoop, error.NotDir => return error.AuxInputNotRegularFile,
        else => return err,
    };
    defer parent.close(io);
    const name = std.fs.path.basename(path);
    const before = try parent.statFile(io, name, .{ .follow_symlinks = false });
    if (before.kind != .file) return error.AuxInputNotRegularFile;
    if (before.size > @as(u64, @intCast(max_bytes))) return error.AuxInputTooLarge;

    var file = try parent.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    const after = try file.stat(io);
    if (after.kind != .file) return error.AuxInputNotRegularFile;
    if (after.inode != before.inode or after.size != before.size) return error.AuxInputChanged;
    if (after.size > @as(u64, @intCast(max_bytes))) return error.AuxInputTooLarge;

    var reader = file.reader(io, &.{});
    return reader.interface.allocRemaining(allocator, .limited(max_bytes)) catch |err| switch (err) {
        error.StreamTooLong => error.AuxInputTooLarge,
        else => return err,
    };
}

/// Hex SHA-256 of a file's contents. Used by tests to prove the audited
/// source tree is never mutated (before/after comparison).
pub fn hashFile(io: std.Io, gpa: std.mem.Allocator, dir: std.Io.Dir, path: []const u8) ![]u8 {
    const bytes = try readFileAlloc(io, dir, path, gpa);
    return util.sha256Hex(gpa, bytes);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn ta() std.heap.ArenaAllocator {
    return std.heap.ArenaAllocator.init(std.testing.allocator);
}

test "unmarked non-empty output refused" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    try std.Io.Dir.cwd().createDirPath(io, final_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/precious.txt", .{final_path}), .data = "do not clobber" });
    try std.testing.expectError(error.RefuseUnownedOutput, prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage"));
}

test "forged marker with foreign output entries is refused" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    try std.Io.Dir.cwd().createDirPath(io, final_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ final_path, util.output_owner_marker }), .data = util.output_owner_marker_content });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/precious.txt", .{final_path}), .data = "do not clobber" });
    try std.testing.expectError(error.RefuseUnownedOutput, prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage"));
    const precious = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/precious.txt", .{final_path}), a);
    try std.testing.expectEqualStrings("do not clobber", precious);
}

test "non-directory output path is refused before staging" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = final_path, .data = "not a directory" });
    try std.testing.expectError(error.RefuseUnownedOutput, prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage"));
    const stat = try std.Io.Dir.cwd().statFile(io, final_path, .{});
    try std.testing.expectEqual(std.Io.File.Kind.file, stat.kind);
}

test "owned backup is restored when final output is absent" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    const backup_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-backup", .{final_path});
    try std.Io.Dir.cwd().createDirPath(io, backup_path);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ backup_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{backup_path}), "{\"previous\":true}");

    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");

    const data = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{final_path}), a);
    try std.testing.expectEqualStrings("{\"previous\":true}", data);
}

test "marker filename without marker content is refused" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    try std.Io.Dir.cwd().createDirPath(io, final_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/precious.txt", .{final_path}), .data = "mine" });
    // A marker file with the right name but the wrong bytes must be refused.
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/{s}", .{ final_path, util.output_owner_marker }), .data = "format=someone-else\n" });
    try std.testing.expectError(error.RefuseUnownedOutput, prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage"));
    // The unrelated file survives.
    const precious = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/precious.txt", .{final_path}), a);
    try std.testing.expectEqualStrings("mine", precious);
}

test "unrelated backup directory survives publish refusal" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    const stage_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-stage", .{final_path});
    const backup_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-backup", .{final_path});
    // A valid owned final output.
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{\"v\":1}");
    try publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup");
    // An unrelated, unmarked directory at the backup path.
    try std.Io.Dir.cwd().createDirPath(io, backup_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/unrelated.txt", .{backup_path}), .data = "keep me" });
    // Publish must refuse instead of deleting the unrelated backup.
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{\"v\":2}");
    try std.testing.expectError(error.RefuseUnownedBackup, publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup"));
    // The unrelated backup and its file survive unchanged; final is untouched.
    const kept = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/unrelated.txt", .{backup_path}), a);
    try std.testing.expectEqualStrings("keep me", kept);
    const final_data = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{final_path}), a);
    try std.testing.expectEqualStrings("{\"v\":1}", final_data);
}

test "unrelated file at backup path is refused, not replaced" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    const stage_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-stage", .{final_path});
    const backup_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-backup", .{final_path});
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{\"v\":1}");
    try publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup");
    // An unrelated regular *file* (not a directory) at the backup path.
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = backup_path, .data = "someone else's file" });
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{\"v\":2}");
    try std.testing.expectError(error.RefuseUnownedBackup, publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup"));
    // The unrelated file survives byte-for-byte; final is untouched.
    const kept = try readFileAlloc(io, std.Io.Dir.cwd(), backup_path, a);
    try std.testing.expectEqualStrings("someone else's file", kept);
    const final_data = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{final_path}), a);
    try std.testing.expectEqualStrings("{\"v\":1}", final_data);
}

test "marked output replaced atomically" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const final_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/out", .{tmp.sub_path});
    const stage_path = try std.fmt.allocPrint(a, "{s}.boris-content-audit-stage", .{final_path});
    // First publish.
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{}");
    try publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup");
    try std.testing.expect((std.Io.Dir.cwd().openDir(io, final_path, .{}) catch null) != null);
    // Second publish over the marked output; the owned backup is replaced.
    try prepareOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage");
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/{s}", .{ stage_path, util.output_owner_marker }), util.output_owner_marker_content);
    try writeBytes(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{stage_path}), "{\"v\":2}");
    try publishOwnedStage(io, tmp.dir, "out", "out.boris-content-audit-stage", "out.boris-content-audit-backup");
    const data = try readFileAlloc(io, std.Io.Dir.cwd(), try std.fmt.allocPrint(a, "{s}/report.json", .{final_path}), a);
    try std.testing.expectEqualStrings("{\"v\":2}", data);
}

test "hashFile deterministic" {
    const io = std.testing.io;
    var arena = ta();
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer {
        tmp.dir.close(io);
        tmp.parent_dir.deleteTree(io, &tmp.sub_path) catch {};
        tmp.parent_dir.close(io);
    }
    const p = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/a.md", .{tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = "hello" });
    const h1 = try hashFile(io, a, std.Io.Dir.cwd(), p);
    const h2 = try hashFile(io, a, std.Io.Dir.cwd(), p);
    try std.testing.expectEqualStrings(h1, h2);
}
