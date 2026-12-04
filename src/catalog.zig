//! SourceCatalog: the minimal source boundary for the generic audit.
//!
//! It wraps the existing loader pieces without changing their semantics:
//! `audit.discoverFiles` (symlink refusal, reserved trees, page family, the
//! output-dir skip, sorted order), the `max_discovered_files` prefix,
//! `audit.PageReader` (no-follow, bounded reads), `identity.canonicalEntityId`
//! with explicit-`id` override, and `frontmatter.parse` with the same
//! malformed classification the poetry audit reports (`audit.malformedReasonOf`).
//! A test pins that classification against `audit.run`.
//!
//! The catalog additionally keeps each source's original bytes and body
//! offset for inspection, under an explicit corpus byte bound.

const std = @import("std");
const util = @import("util.zig");
const audit = @import("audit.zig");
const identity = @import("identity.zig");
const frontmatter = @import("frontmatter.zig");

/// Total original bytes the catalog retains. Sources past the bound are
/// listed with status `corpus_limit` and are never read.
pub const max_corpus_bytes: usize = 512 * 1024 * 1024;

pub const Status = enum {
    /// Frontmatter accepted: body offset known, bytes valid UTF-8 and within
    /// `frontmatter.max_source_bytes`.
    inspectable,
    /// Frontmatter rejected (see `malformed`); the body boundary is unknown.
    malformed,
    unreadable,
    corpus_limit,
};

pub const Entry = struct {
    /// Content-root-relative path.
    path: []const u8,
    collection: []const u8,
    /// Explicit `id`, else the path-derived identity; null when neither
    /// exists (invalid path, or frontmatter rejected).
    id: ?[]const u8 = null,
    status: Status,
    /// Same value the poetry audit reports for this source. An inspectable
    /// source can still carry `invalid_path`.
    malformed: ?audit.MalformedReason = null,
    bytes: []const u8 = "",
    body_offset: usize = 0,
    /// Declared frontmatter evidence of an inspectable source (views into
    /// `bytes`): the explicit `parent` and the `relations` list.
    parent: ?[]const u8 = null,
    relations: []const frontmatter.Relation = &.{},
};

pub const Catalog = struct {
    /// Sorted by path.
    entries: []const Entry,
    skipped: []const audit.SkippedEntry,
    discovered: usize,
    discovery_truncated: bool,
    corpus_truncated: bool,
};

pub const Options = struct {
    content_root: []const u8,
    content_root_abs: []const u8 = "",
    out_abs: ?[]const u8 = null,
    page_family: identity.PageFamily = .markdown,
};

pub fn load(io: std.Io, gpa: std.mem.Allocator, root_dir: std.Io.Dir, options: Options) audit.DiscoveryError!Catalog {
    const discovery = try audit.discoverFiles(io, gpa, root_dir, options.content_root, options.content_root_abs, options.out_abs, options.page_family);
    const files = discovery.pages[0..@min(discovery.pages.len, audit.max_discovered_files)];
    const entries = try gpa.alloc(Entry, files.len);
    var pages: audit.PageReader = .{ .root = root_dir, .content_root = options.content_root };
    defer pages.close(io);
    var retained: usize = 0;
    var corpus_truncated = false;
    for (files, entries) |rel, *entry| {
        entry.* = .{ .path = rel, .collection = audit.collectionOfPath(rel), .status = .inspectable };
        if (corpus_truncated) {
            entry.status = .corpus_limit;
            continue;
        }
        const read = pages.read(io, gpa, rel) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            entry.status = .unreadable;
            continue;
        };
        if (retained + read.bytes.len > max_corpus_bytes) {
            gpa.free(read.bytes);
            corpus_truncated = true;
            entry.status = .corpus_limit;
            continue;
        }
        retained += read.bytes.len;
        try classify(gpa, entry, read, options.page_family);
    }
    return .{
        .entries = entries,
        .skipped = discovery.skipped,
        .discovered = discovery.pages.len,
        .discovery_truncated = discovery.pages.len > files.len,
        .corpus_truncated = corpus_truncated,
    };
}

/// Mirrors `audit.appendRecord`'s identity and malformed precedence:
/// invalid path first, then oversized, then the frontmatter verdict.
fn classify(gpa: std.mem.Allocator, entry: *Entry, read: audit.PageBytes, family: identity.PageFamily) !void {
    entry.bytes = read.bytes;
    const derived = identity.canonicalEntityId(gpa, entry.path, family) catch |err| blk: {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        entry.malformed = .invalid_path;
        break :blk null;
    };
    if (read.oversized and entry.malformed == null) entry.malformed = .oversized;
    switch (try frontmatter.parse(gpa, read.bytes)) {
        .ok => |p| {
            entry.id = p.id orelse derived;
            entry.body_offset = p.body_offset;
            entry.parent = p.parent;
            entry.relations = p.relations;
        },
        .err => |issue| {
            if (entry.malformed == null) entry.malformed = audit.malformedReasonOf(issue);
            entry.status = .malformed;
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn loadFixture(io: std.Io, a: std.mem.Allocator, root: []const u8) !Catalog {
    var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer root_dir.close(io);
    return load(io, a, root_dir, .{ .content_root = "content" });
}

test "catalog classification matches the poetry audit on the compat fixtures" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "fixtures/compat/cases/malformed", "fixtures/compat/cases/poetry", "fixtures/compat/cases/unicode" }) |root| {
        const cat = try loadFixture(io, a, root);
        var root_dir = try std.Io.Dir.cwd().openDir(io, root, .{});
        defer root_dir.close(io);
        const result = try audit.run(io, a, root_dir, .{ .root_dir = root, .content_root = "content", .out_dir = "unused" });
        try std.testing.expectEqual(result.records.len, cat.entries.len);
        for (result.records) |rec| {
            const entry = for (cat.entries) |e| {
                if (util.eql(e.path, rec.source_path)) break e;
            } else return error.TestUnexpectedResult;
            try std.testing.expectEqual(rec.malformed_reason, entry.malformed);
            try std.testing.expectEqualStrings(rec.collection, entry.collection);
            if (rec.id) |id| try std.testing.expectEqualStrings(id, entry.id.?) else try std.testing.expect(entry.id == null);
            try std.testing.expectEqual(entry.status == .malformed, entry.malformed != null and entry.malformed != .invalid_path);
        }
    }
}

test "catalog keeps original bytes and body offsets, sorted by path" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cat = try loadFixture(io, a, "fixtures/compat/cases/malformed");
    for (cat.entries[1..], 0..) |e, i| try std.testing.expect(std.mem.order(u8, cat.entries[i].path, e.path) == .lt);
    for (cat.entries) |e| {
        if (util.eql(e.path, "lorelog/ok.md")) {
            try std.testing.expectEqual(Status.inspectable, e.status);
            try std.testing.expect(std.mem.startsWith(u8, e.bytes, "---"));
            try std.testing.expect(e.body_offset > 0 and e.body_offset <= e.bytes.len);
        }
        if (util.eql(e.path, "lorelog/bad-utf8.md")) try std.testing.expectEqual(Status.malformed, e.status);
        if (util.eql(e.path, "Bad Dir/page.md")) try std.testing.expectEqual(audit.MalformedReason.invalid_path, e.malformed.?);
    }
}
