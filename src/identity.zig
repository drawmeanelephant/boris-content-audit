//! Canonical path-derived entity identity for boris-content-audit.
//!
//! Mirrors the Boris identity-and-paths contract pinned in README.md for the
//! Markdown/MDX pages this audit discovers: canonicalize the content-root-relative
//! source path, strip exactly one selected page extension, preserve case, and
//! validate the resulting entity id shape.

const std = @import("std");

pub const max_entity_id_bytes: usize = 255;

pub const PathError = error{
    EmptyPath,
    AbsolutePath,
    IllegalSegment,
    EmptyId,
    UnsupportedExtension,
    IdTooLong,
} || std.mem.Allocator.Error;

fn isSep(c: u8) bool {
    return c == '/' or c == '\\';
}

/// True when `id` is a well-formed Boris entity id: relative, `/`-separated,
/// non-empty segments only, no `.`/`..` segments, no URL-significant bytes,
/// no whitespace, valid UTF-8, and at most 255 UTF-8 bytes.
pub fn validateEntityId(id: []const u8) bool {
    if (id.len == 0 or id.len > max_entity_id_bytes) return false;
    if (id[0] == '/') return false;
    if (id[id.len - 1] == '/' or id[id.len - 1] == '\\') return false;

    var i: usize = 0;
    while (i < id.len) {
        const start = i;
        while (i < id.len and id[i] != '/' and id[i] != '\\') : (i += 1) {}
        if (i < id.len and id[i] == '\\') return false;
        const seg = id[start..i];
        if (seg.len == 0) return false;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;

        var view = std.unicode.Utf8View.init(seg) catch return false;
        var it = view.iterator();
        while (it.nextCodepoint()) |cp| {
            if (cp < 0x80) {
                switch (cp) {
                    ' ', '\t', '\n', 0x0B, 0x0C, '\r', '#', '?', '%' => return false,
                    else => {},
                }
            } else if (isUnicodeWhitespace(cp)) {
                return false;
            }
        }
        if (i < id.len) i += 1;
    }
    return true;
}

fn isUnicodeWhitespace(c: u21) bool {
    return switch (c) {
        0x85,
        0xA0,
        0x1680,
        0x2000...0x200A,
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
        => true,
        else => false,
    };
}

/// Normalize a content-root-relative path without folding away illegal
/// segments. A single leading `./` or `.\\` may be stripped; every other
/// empty, `.`, or `..` segment is invalid.
pub fn canonicalize(allocator: std.mem.Allocator, raw: []const u8) PathError![]u8 {
    if (raw.len == 0) return error.EmptyPath;
    if (isSep(raw[0])) return error.AbsolutePath;
    if (raw.len >= 2 and raw[1] == ':' and std.ascii.isAlphabetic(raw[0])) return error.AbsolutePath;

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    var i: usize = 0;
    if (i + 1 < raw.len and raw[i] == '.' and isSep(raw[i + 1])) i += 2;
    var need_slash = false;
    while (i < raw.len) {
        if (isSep(raw[i])) return error.IllegalSegment;
        const seg_start = i;
        while (i < raw.len and !isSep(raw[i])) : (i += 1) {}
        const seg = raw[seg_start..i];
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return error.IllegalSegment;

        if (need_slash) try buf.append(allocator, '/');
        try buf.appendSlice(allocator, seg);
        need_slash = true;

        if (i < raw.len) {
            i += 1;
            if (i >= raw.len or isSep(raw[i])) return error.IllegalSegment;
        }
    }
    if (buf.items.len == 0) return error.EmptyPath;
    return try buf.toOwnedSlice(allocator);
}

pub fn pageExtensionLen(source_path: []const u8) ?usize {
    if (std.mem.endsWith(u8, source_path, ".mdx")) return ".mdx".len;
    if (std.mem.endsWith(u8, source_path, ".md")) return ".md".len;
    return null;
}

fn stemFromSourcePath(source_path: []const u8) PathError![]const u8 {
    const ext_len = pageExtensionLen(source_path) orelse return error.UnsupportedExtension;
    const stem = source_path[0 .. source_path.len - ext_len];
    if (stem.len == 0) return error.EmptyId;
    if (stem[stem.len - 1] == '/' or stem[stem.len - 1] == '\\') return error.EmptyId;
    return stem;
}

/// Derive the canonical entity id from a content-root-relative source path.
/// Exactly one trailing lowercase `.md` or `.mdx` extension is stripped.
pub fn canonicalEntityId(allocator: std.mem.Allocator, source_path: []const u8) PathError![]u8 {
    const canon = try canonicalize(allocator, source_path);
    defer allocator.free(canon);

    const stem = try stemFromSourcePath(canon);
    if (stem.len > max_entity_id_bytes) return error.IdTooLong;
    if (!validateEntityId(stem)) return error.IllegalSegment;
    return try allocator.dupe(u8, stem);
}

test "canonical entity id strips one page extension and preserves case" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try std.testing.expectEqualStrings("Guides/Intro", try canonicalEntityId(a, "Guides/Intro.md"));
    try std.testing.expectEqualStrings("Guides/Intro", try canonicalEntityId(a, "Guides/Intro.mdx"));
    try std.testing.expectEqualStrings("my.notes", try canonicalEntityId(a, "my.notes.md"));
    try std.testing.expectError(error.UnsupportedExtension, canonicalEntityId(a, "Guides/Intro.MDX"));
}

test "canonical entity id normalizes separators after validating segments" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try std.testing.expectEqualStrings("a/b/c", try canonicalEntityId(a, "a\\b\\c.md"));
    try std.testing.expectError(error.IllegalSegment, canonicalEntityId(a, "guides//intro.md"));
    try std.testing.expectError(error.IllegalSegment, canonicalEntityId(a, "guides/../intro.md"));
    try std.testing.expectError(error.AbsolutePath, canonicalEntityId(a, "/guides/intro.md"));
}

test "entity ids reject url-significant bytes and whitespace" {
    try std.testing.expect(validateEntityId("changelog/2026-04-22-init"));
    try std.testing.expect(!validateEntityId("guides/in tro"));
    try std.testing.expect(!validateEntityId("guides/intro?"));
    try std.testing.expect(!validateEntityId("guides/intro#"));
    try std.testing.expect(!validateEntityId("guides/intro%"));
    try std.testing.expect(!validateEntityId("guides/in\u{00A0}tro"));
}
