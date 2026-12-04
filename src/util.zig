//! Shared deterministic helpers for boris-content-audit.
//!
//! Everything here is byte-stable: fixed escaping rules, sorted iteration,
//! and content hashing. No host clock, no random values, no absolute paths.

const std = @import("std");
const builtin = @import("builtin");

/// Audit-tool implementation version. Bump this when audit behavior changes.
pub const audit_tool_version = "0.2.0";
/// Boris grammar release pin validated by this implementation.
pub const boris_grammar_pin = "v2026.11.0";
pub const format_id = "boris-content-audit";
/// Audit-tool release id printed by `--version`. This intentionally tracks
/// the audit implementation, never the Boris product version; the Boris
/// grammar pin remains separate in report provenance.
pub const release_id = format_id ++ "/" ++ audit_tool_version;
pub const report_schema_version: u32 = 1;
pub const report_schema_v2_version: u32 = 2;
pub const output_owner_marker = ".boris-content-audit-output";
pub const stage_suffix = ".boris-content-audit-stage";
pub const backup_suffix = ".boris-content-audit-backup";

/// Exact ownership marker content. A directory is only treated as tool-owned
/// when this file exists **and** its bytes match this string exactly; a marker
/// with the right name but the wrong content is refused.
pub const output_owner_marker_content = "format=boris-content-audit\nschema_version=1\n";

/// Hard bound on the marker file we are willing to read during ownership
/// validation (markers are tiny; anything larger is not ours).
pub const max_marker_bytes: usize = 1024;
pub const max_policy_bytes: usize = 1024 * 1024;
pub const max_previous_report_bytes: usize = 64 * 1024 * 1024;
pub const max_json_container_depth: usize = 64;

pub fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub fn trim(s: []const u8) []const u8 {
    var start: usize = 0;
    var end: usize = s.len;
    while (start < end and (s[start] == ' ' or s[start] == '\t')) start += 1;
    while (end > start and (s[end - 1] == ' ' or s[end - 1] == '\t')) end -= 1;
    return s[start..end];
}

/// Case-insensitive ASCII equality (used only for documented policy flags,
/// never for identity resolution).
pub fn asciiCaseEqual(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ac, bc| {
        const al = if (ac >= 'A' and ac <= 'Z') ac + ('a' - 'A') else ac;
        const bl = if (bc >= 'A' and bc <= 'Z') bc + ('a' - 'A') else bc;
        if (al != bl) return false;
    }
    return true;
}

/// Append a JSON string. Valid UTF-8 is preserved byte-for-byte, control
/// bytes are escaped, and invalid UTF-8 bytes use surrogateescape escapes.
pub fn appendJsonString(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try buf.append(gpa, '"');
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        switch (c) {
            '"' => {
                try buf.appendSlice(gpa, "\\\"");
                i += 1;
                continue;
            },
            '\\' => {
                try buf.appendSlice(gpa, "\\\\");
                i += 1;
                continue;
            },
            '\n' => {
                try buf.appendSlice(gpa, "\\n");
                i += 1;
                continue;
            },
            '\r' => {
                try buf.appendSlice(gpa, "\\r");
                i += 1;
                continue;
            },
            '\t' => {
                try buf.appendSlice(gpa, "\\t");
                i += 1;
                continue;
            },
            else => {},
        }
        if (c < 0x20) {
            try buf.print(gpa, "\\u{x:0>4}", .{c});
            i += 1;
        } else if (c < 0x80) {
            try buf.append(gpa, c);
            i += 1;
        } else {
            const len = std.unicode.utf8ByteSequenceLength(c) catch 1;
            if (len > 1 and i + len <= s.len) {
                if (std.unicode.utf8Decode(s[i .. i + len])) |_| {
                    try buf.appendSlice(gpa, s[i .. i + len]);
                    i += len;
                    continue;
                } else |_| {}
            }
            try buf.print(gpa, "\\u{x:0>4}", .{@as(u21, 0xdc00) + c});
            i += 1;
        }
    }
    try buf.append(gpa, '"');
}

/// Append a reversible JSON evidence string. Valid UTF-8 is encoded as its
/// Unicode scalar values. Bytes that are not part of valid UTF-8 are encoded
/// with the surrogateescape convention (`\udc80` through `\udcff`), which
/// keeps raw filesystem bytes distinct from valid Unicode text.
pub fn appendJsonEvidenceString(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try buf.append(gpa, '"');
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        switch (c) {
            '"' => {
                try buf.appendSlice(gpa, "\\\"");
                i += 1;
                continue;
            },
            '\\' => {
                try buf.appendSlice(gpa, "\\\\");
                i += 1;
                continue;
            },
            '\n' => {
                try buf.appendSlice(gpa, "\\n");
                i += 1;
                continue;
            },
            '\r' => {
                try buf.appendSlice(gpa, "\\r");
                i += 1;
                continue;
            },
            '\t' => {
                try buf.appendSlice(gpa, "\\t");
                i += 1;
                continue;
            },
            else => {},
        }
        if (c < 0x20 or c == 0x7f) {
            try buf.print(gpa, "\\u{x:0>4}", .{c});
            i += 1;
        } else if (c < 0x80) {
            try buf.append(gpa, c);
            i += 1;
        } else {
            var len = std.unicode.utf8ByteSequenceLength(c) catch 1;
            var cp: u21 = @as(u21, 0xdc00) + c;
            if (len > 1 and i + len <= s.len) {
                if (std.unicode.utf8Decode(s[i .. i + len])) |decoded| {
                    cp = decoded;
                } else |_| {
                    len = 1;
                }
            } else {
                len = 1;
            }
            try appendUnicodeScalarEscape(buf, gpa, cp);
            i += len;
        }
    }
    try buf.append(gpa, '"');
}

// ---------------------------------------------------------------------------
// Surrogateescape previous-report input codec
// ---------------------------------------------------------------------------
//
// std.json correctly rejects unpaired surrogate escapes, while schema-v1
// report.json uses `\udc80` through `\udcff` as the documented representation
// for non-UTF-8 filesystem bytes. The parser boundary therefore uses a
// collision-free internal encoding: a literal U+E000 is doubled, and a
// surrogateescape byte is encoded as U+E000 followed by U+E100..U+E17F.
// After std.json parsing, decodeJsonSurrogateescapeString reverses that
// internal encoding to the original bytes. The doubling is what makes this
// reversible for arbitrary valid Unicode input: even literal U+E000 followed
// by U+E100..U+E17F round-trips as text rather than being mistaken for bytes.

const surrogate_leader: u21 = 0xe000;
const surrogate_byte_base: u21 = 0xe100;
const surrogate_leader_utf8 = "\xee\x80\x80";

fn parseHex4(hex: []const u8) ?u21 {
    if (hex.len != 4) return null;
    var value: u21 = 0;
    for (hex) |c| {
        const digit: u21 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => return null,
        };
        value = value * 16 + digit;
    }
    return value;
}

fn appendUnicodeEscape(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, cp: u21) !void {
    try buf.print(gpa, "\\u{x:0>4}", .{cp});
}

/// Append one Unicode scalar value as explicit ASCII escape text. Non-BMP
/// scalar values use the JSON/JavaScript surrogate-pair spelling, while
/// surrogateescape byte values (U+DC80 through U+DCFF) remain one escape.
fn appendUnicodeScalarEscape(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, cp: u21) !void {
    if (cp <= 0xffff) {
        try appendUnicodeEscape(buf, gpa, cp);
    } else {
        const shifted = cp - 0x10000;
        try buf.print(gpa, "\\u{x:0>4}\\u{x:0>4}", .{ 0xd800 + (shifted >> 10), 0xdc00 + (shifted & 0x3ff) });
    }
}

/// Rewrite a schema-v1 JSON document so std.json can parse documented
/// surrogateescape string escapes. Only string tokens are interpreted;
/// escaped backslashes are consumed as complete JSON escape units, so input
/// such as `\\udcff` remains the six literal characters `\udcff`.
pub fn encodeJsonSurrogateescapeInput(gpa: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var in_string = false;
    var pending_high_surrogate = false;
    var container_depth: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        const c = input[i];
        if (!in_string) {
            try out.append(gpa, c);
            switch (c) {
                '"' => in_string = true,
                '[', '{' => {
                    container_depth += 1;
                    if (container_depth > max_json_container_depth) return error.JsonNestingTooDeep;
                },
                ']', '}' => container_depth -|= 1,
                else => {},
            }
            i += 1;
            continue;
        }

        if (c == '"') {
            try out.append(gpa, c);
            in_string = false;
            pending_high_surrogate = false;
            i += 1;
            continue;
        }

        if (c != '\\') {
            // Literal U+E000 is part of the internal sentinel alphabet, so
            // double it whether the input wrote it as raw UTF-8 or as \ue000.
            if (i + 3 <= input.len and std.mem.eql(u8, input[i .. i + 3], surrogate_leader_utf8)) {
                try out.appendSlice(gpa, "\\ue000\\ue000");
                i += 3;
            } else {
                try out.append(gpa, c);
                i += 1;
            }
            pending_high_surrogate = false;
            continue;
        }

        if (i + 1 >= input.len) {
            try out.append(gpa, c);
            i += 1;
            pending_high_surrogate = false;
            continue;
        }
        const next = input[i + 1];
        if (next == 'u' and i + 6 <= input.len) {
            if (parseHex4(input[i + 2 .. i + 6])) |cp| {
                if (cp >= 0xd800 and cp <= 0xdbff) {
                    // A high surrogate is the first half of a valid JSON
                    // surrogate pair. The following low surrogate belongs to
                    // that scalar value and must not be read as a byte.
                    try out.appendSlice(gpa, input[i .. i + 6]);
                    pending_high_surrogate = true;
                    i += 6;
                    continue;
                }
                if (cp >= 0xdc00 and cp <= 0xdfff) {
                    if (!pending_high_surrogate and cp >= 0xdc80 and cp <= 0xdcff) {
                        try appendUnicodeEscape(&out, gpa, surrogate_leader);
                        try appendUnicodeEscape(&out, gpa, surrogate_byte_base + (cp - 0xdc80));
                    } else {
                        try out.appendSlice(gpa, input[i .. i + 6]);
                    }
                    pending_high_surrogate = false;
                    i += 6;
                    continue;
                }
                if (cp == surrogate_leader) {
                    try out.appendSlice(gpa, "\\ue000\\ue000");
                } else {
                    try out.appendSlice(gpa, input[i .. i + 6]);
                }
                pending_high_surrogate = false;
                i += 6;
                continue;
            }
        }

        // Copy every other escape as one lexical unit. In particular, an
        // escaped backslash consumes both bytes so a following `u` can never
        // be mistaken for a \u escape introducer.
        try out.append(gpa, c);
        try out.append(gpa, next);
        pending_high_surrogate = false;
        i += 2;
    }
    return try out.toOwnedSlice(gpa);
}

fn utf8SequenceAt(s: []const u8, i: usize) ?struct { len: usize, cp: u21 } {
    if (i >= s.len) return null;
    const len = std.unicode.utf8ByteSequenceLength(s[i]) catch return null;
    if (i + len > s.len) return null;
    const cp = std.unicode.utf8Decode(s[i .. i + len]) catch return null;
    return .{ .len = len, .cp = cp };
}

/// Reverse the internal encoding produced by encodeJsonSurrogateescapeInput.
/// Strings without the sentinel are returned as-is; normal valid UTF-8
/// therefore remains byte-for-byte identical.
pub fn decodeJsonSurrogateescapeString(gpa: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.indexOf(u8, s, surrogate_leader_utf8) == null) return s;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < s.len) {
        const first = utf8SequenceAt(s, i) orelse {
            try out.append(gpa, s[i]);
            i += 1;
            continue;
        };
        if (first.cp != surrogate_leader) {
            try out.appendSlice(gpa, s[i .. i + first.len]);
            i += first.len;
            continue;
        }
        const second_index = i + first.len;
        const second = utf8SequenceAt(s, second_index);
        if (second != null and second.?.cp == surrogate_leader) {
            try out.appendSlice(gpa, surrogate_leader_utf8);
            i = second_index + second.?.len;
        } else if (second != null and second.?.cp >= surrogate_byte_base and second.?.cp <= surrogate_byte_base + 0x7f) {
            try out.append(gpa, @intCast(0x80 + (second.?.cp - surrogate_byte_base)));
            i = second_index + second.?.len;
        } else {
            // The encoder never emits an unmatched leader. If one appears,
            // keep it as literal text rather than dropping input bytes.
            try out.appendSlice(gpa, surrogate_leader_utf8);
            i += first.len;
        }
    }
    return try out.toOwnedSlice(gpa);
}

/// Decode every string value in a dynamically parsed JSON tree. Schema-v1
/// object keys are fixed ASCII names, so values are the compatibility
/// surface needed for delta comparison.
pub fn decodeJsonSurrogateescapeStrings(gpa: std.mem.Allocator, value: *std.json.Value) !void {
    switch (value.*) {
        .string => |s| value.* = .{ .string = try decodeJsonSurrogateescapeString(gpa, s) },
        .array => |arr| {
            for (arr.items) |*item| try decodeJsonSurrogateescapeStrings(gpa, item);
        },
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| try decodeJsonSurrogateescapeStrings(gpa, entry.value_ptr);
        },
        else => {},
    }
}

test "surrogateescape json input decoding is lexical and reversible" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const input =
        \\{"byte":"x\udcffy","literal":"\\udcff","pair":"\\\udcff","valid_pair":"\ud800\udc80","sentinel":"\ue000","sentinel_sequence":"\ue000\ue100","upper":"\uDCFF","valid_utf8":"\u00ff"}
    ;

    const parser_input = try encodeJsonSurrogateescapeInput(a, input);
    var parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, parser_input, .{});
    try decodeJsonSurrogateescapeStrings(a, &parsed);
    const obj = parsed.object;

    try std.testing.expectEqualStrings("x\xffy", obj.get("byte").?.string);
    try std.testing.expectEqualStrings("\\udcff", obj.get("literal").?.string);
    try std.testing.expectEqualStrings("\\\xff", obj.get("pair").?.string);
    try std.testing.expectEqualStrings("\xf0\x90\x82\x80", obj.get("valid_pair").?.string); // U+10080
    try std.testing.expectEqualStrings("\xee\x80\x80", obj.get("sentinel").?.string); // U+E000
    try std.testing.expectEqualStrings("\xee\x80\x80\xee\x84\x80", obj.get("sentinel_sequence").?.string); // U+E000 U+E100
    try std.testing.expectEqualStrings("\xff", obj.get("upper").?.string);
    try std.testing.expectEqualStrings("\xc3\xbf", obj.get("valid_utf8").?.string);
}

test "no-follow directory open refuses a symlink at any component" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "real/child");
    try tmp.dir.symLink(io, "real", "link", .{ .is_directory = true });

    var ok = try openDirNoFollow(io, tmp.dir, "real/./child", .{});
    ok.close(io);
    try std.testing.expect(std.meta.isError(openDirNoFollow(io, tmp.dir, "link/child", .{})));
    try std.testing.expect(std.meta.isError(openDirNoFollow(io, tmp.dir, "real/../link", .{})));
}

test "identity display escaping is reversible for escapes whitespace and invalid bytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try appendMarkdownIdentityEscaped(&buf, a, "bad\xff literal\\udcff a  b \xc3\xbf");
    try std.testing.expectEqualStrings("bad\\udcff\\u0020literal\\u005cudcff\\u0020a\\u0020\\u0020b\\u0020\\u00ff", buf.items);

    buf.clearRetainingCapacity();
    try appendHtmlIdentityEscaped(&buf, a, "bad\xff literal\\udcff a  b \xc3\xbf");
    try std.testing.expectEqualStrings("bad\\udcff\\u0020literal\\u005cudcff\\u0020a\\u0020\\u0020b\\u0020\\u00ff", buf.items);
}

test "machine identity display escapes controls unicode and escape-shaped text" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try appendUtf8Display(&buf, a, "a\x00b\x01c\x7fd");
    try std.testing.expectEqualStrings("a\\u0000b\\u0001c\\u007fd", buf.items);

    buf.clearRetainingCapacity();
    try appendUtf8Display(&buf, a, "caf\xc3\xa9 cafe\xcc\x81 \xf0\x9f\x98\x80");
    try std.testing.expectEqualStrings("caf\\u00e9 cafe\\u0301 \\ud83d\\ude00", buf.items);

    buf.clearRetainingCapacity();
    try appendUtf8Display(&buf, a, "literal\\u00ff");
    try std.testing.expectEqualStrings("literal\\u005cu00ff", buf.items);
}

pub fn appendJsonBool(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, v: bool) !void {
    try buf.appendSlice(gpa, if (v) "true" else "false");
}

pub fn appendJsonNumber(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, n: usize) !void {
    try buf.print(gpa, "{d}", .{n});
}

/// Append `s` as exactly one argument of a POSIX-shell command line.
///
/// This is the single documented escaping path for every caller-controlled
/// value that survives into the emitted reproduction command (`--content-root`,
/// `--revision`, `--collection`, and the format/fail-on names). Values made
/// only of "plain" characters (ASCII alphanumerics plus `._-/`) are emitted
/// raw so stable values such as `rev-abc` stay byte-identical; anything else
/// is wrapped in single quotes with the standard `'\''` idiom, which keeps the
/// exact argument boundary under any POSIX shell (spaces, single quotes,
/// dollar signs, backticks, and shell metacharacters all survive literally).
pub fn appendShellQuoted(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    if (isPlainShellWord(s)) {
        try buf.appendSlice(gpa, s);
        return;
    }
    try buf.append(gpa, '\'');
    for (s) |c| {
        if (c == '\'') {
            // Close the quote, emit an escaped quote, reopen the quote.
            try buf.appendSlice(gpa, "'\\''");
        } else {
            try buf.append(gpa, c);
        }
    }
    try buf.append(gpa, '\'');
}

/// True when `s` is non-empty and needs no quoting under a POSIX shell.
/// Anything outside the plain set (whitespace, quotes, `$`, backticks,
/// glob/metacharacters, control bytes, ...) forces single-quote wrapping.
fn isPlainShellWord(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        const plain = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or
            c == '.' or c == '_' or c == '-' or c == '/';
        if (!plain) return false;
    }
    return true;
}

fn appendInvalidByteDisplay(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, c: u8) !void {
    try buf.print(gpa, "\\u{x:0>4}", .{@as(u21, 0xdc00) + c});
}

fn appendAsciiDisplayEscape(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, c: u8) !void {
    try buf.print(gpa, "\\u{x:0>4}", .{@as(u21, c)});
}

/// Bytes that cannot be emitted raw in a machine identity display without
/// losing exactness: the escape introducer, every ASCII control byte, DEL,
/// and whitespace (including space, which renderers may collapse or trim).
fn isIdentityEscapedByte(c: u8) bool {
    return c == '\\' or c == ' ' or c < 0x20 or c == 0x7f;
}

fn appendNonAsciiDisplay(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, i: *usize, encode_scalars: bool) !void {
    const c = s[i.*];
    if (utf8SequenceAt(s, i.*)) |seq| {
        if (encode_scalars) {
            try appendUnicodeScalarEscape(buf, gpa, seq.cp);
        } else {
            try buf.appendSlice(gpa, s[i.* .. i.* + seq.len]);
        }
        i.* += seq.len;
    } else {
        try appendInvalidByteDisplay(buf, gpa, c);
        i.* += 1;
    }
}

/// Append untrusted bytes as ASCII-only reversible display text. Printable
/// ASCII except backslash remains readable; ASCII control bytes and DEL are
/// explicit `\u0000`-style escapes, valid non-ASCII UTF-8 is encoded by
/// Unicode scalar value, and each invalid byte becomes the documented
/// surrogateescape escape text `\udc80` through `\udcff`.
pub fn appendUtf8Display(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            if (c == '\\' or c < 0x20 or c == 0x7f) {
                try appendAsciiDisplayEscape(buf, gpa, c);
            } else {
                try buf.append(gpa, c);
            }
            i += 1;
            continue;
        }
        try appendNonAsciiDisplay(buf, gpa, s, &i, true);
    }
}

fn appendHtmlEscapedDisplay(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, identity_whitespace: bool) !void {
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            if (identity_whitespace and isIdentityEscapedByte(c)) {
                try appendAsciiDisplayEscape(buf, gpa, c);
            } else switch (c) {
                '&' => try buf.appendSlice(gpa, "&amp;"),
                '<' => try buf.appendSlice(gpa, "&lt;"),
                '>' => try buf.appendSlice(gpa, "&gt;"),
                '"' => try buf.appendSlice(gpa, "&quot;"),
                '\'' => try buf.appendSlice(gpa, "&#39;"),
                else => try buf.append(gpa, c),
            }
            i += 1;
            continue;
        }
        try appendNonAsciiDisplay(buf, gpa, s, &i, identity_whitespace);
    }
}

/// HTML-escape untrusted text for static report pages. Valid UTF-8 remains
/// readable; invalid bytes are shown as surrogateescape escape text.
pub fn appendHtmlEscaped(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendHtmlEscapedDisplay(buf, gpa, s, false);
}

/// HTML-escape a canonical identity/path/owner value. ASCII whitespace is
/// rendered as `\u0009`-style escape text so whitespace-distinct identities
/// remain distinct after browser whitespace collapsing and copying.
pub fn appendHtmlIdentityEscaped(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendHtmlEscapedDisplay(buf, gpa, s, true);
}

fn appendMarkdownEscapedDisplay(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, identity_whitespace: bool) !void {
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            if (identity_whitespace and isIdentityEscapedByte(c)) {
                try appendAsciiDisplayEscape(buf, gpa, c);
            } else switch (c) {
                '|', '`', '\\', '[', ']', '*', '~', '!', ':', '$' => {
                    try buf.append(gpa, '\\');
                    try buf.append(gpa, c);
                },
                '_' => {
                    const prev_alnum = i > 0 and ((s[i - 1] >= 'a' and s[i - 1] <= 'z') or (s[i - 1] >= 'A' and s[i - 1] <= 'Z') or (s[i - 1] >= '0' and s[i - 1] <= '9'));
                    const next_alnum = i + 1 < s.len and ((s[i + 1] >= 'a' and s[i + 1] <= 'z') or (s[i + 1] >= 'A' and s[i + 1] <= 'Z') or (s[i + 1] >= '0' and s[i + 1] <= '9'));
                    if (!(prev_alnum and next_alnum)) try buf.append(gpa, '\\');
                    try buf.append(gpa, c);
                },
                '&' => try buf.appendSlice(gpa, "&amp;"),
                '<' => try buf.appendSlice(gpa, "&lt;"),
                '>' => try buf.appendSlice(gpa, "&gt;"),
                '\n', '\r' => try buf.append(gpa, ' '),
                else => try buf.append(gpa, c),
            }
            i += 1;
            continue;
        }
        try appendNonAsciiDisplay(buf, gpa, s, &i, identity_whitespace);
    }
}

/// Escape untrusted text for Markdown table cells and plain prose.
/// Neutralizes `|` (column breakout), inline code, links/images, emphasis,
/// strikethrough, emoji aliases, math spans, `\` (escape prefix), line breaks
/// (row breakout), and HTML (`<`, `>`, `&`) which GitHub renders inside
/// Markdown (including tables). Valid UTF-8 remains readable; invalid bytes
/// are shown as surrogateescape escape text.
pub fn appendMarkdownEscaped(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendMarkdownEscapedDisplay(buf, gpa, s, false);
}

/// Markdown-escape a canonical identity/path/owner value using the same
/// whitespace-visible representation as appendHtmlIdentityEscaped.
pub fn appendMarkdownIdentityEscaped(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendMarkdownEscapedDisplay(buf, gpa, s, true);
}

test "markdown escaping neutralizes inline syntax" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);

    try appendMarkdownEscaped(&buf, a, "haikus/HAI-[GHOST](notes) *em* _em_ `code` ~strike~ ![img](x) :smile: $x^2$ stale_exact_mapping_key");
    try std.testing.expectEqualStrings("haikus/HAI-\\[GHOST\\](notes) \\*em\\* \\_em\\_ \\`code\\` \\~strike\\~ \\!\\[img\\](x) \\:smile\\: \\$x^2\\$ stale_exact_mapping_key", buf.items);
}

fn appendMarkdownInlineCodeDisplay(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8, identity_whitespace: bool) !void {
    var max_run: usize = 0;
    var cur: usize = 0;
    for (s) |c| {
        if (c == '`') {
            cur += 1;
            if (cur > max_run) max_run = cur;
        } else {
            cur = 0;
        }
    }
    const fence_len = max_run + 1;
    for (0..fence_len) |_| try buf.append(gpa, '`');
    // CommonMark: pad with a single space when content starts/ends with
    // space or backtick so the fence is unambiguous.
    const edge_space_needs_pad = !identity_whitespace and s.len > 0 and (s[0] == ' ' or s[s.len - 1] == ' ');
    const edge_backtick_needs_pad = s.len > 0 and (s[0] == '`' or s[s.len - 1] == '`');
    const needs_pad = edge_space_needs_pad or edge_backtick_needs_pad;
    if (needs_pad) try buf.append(gpa, ' ');
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c < 0x80) {
            if (identity_whitespace and isIdentityEscapedByte(c)) {
                try appendAsciiDisplayEscape(buf, gpa, c);
            } else if (c == '\n' or c == '\r') {
                try buf.append(gpa, ' ');
            } else {
                try buf.append(gpa, c);
            }
            i += 1;
            continue;
        }
        try appendNonAsciiDisplay(buf, gpa, s, &i, identity_whitespace);
    }
    if (needs_pad) try buf.append(gpa, ' ');
    for (0..fence_len) |_| try buf.append(gpa, '`');
}

/// Append `s` as a Markdown inline-code span with a fence that cannot be
/// broken by backticks inside `s`. Uses the shortest fence longer than any
/// backtick run in `s`, exactly as CommonMark specifies for code spans.
pub fn appendMarkdownInlineCode(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendMarkdownInlineCodeDisplay(buf, gpa, s, false);
}

/// Append a canonical identity/path/owner value as Markdown inline code,
/// with ASCII whitespace rendered as reversible `\u0020`-style escape text.
pub fn appendMarkdownIdentityInlineCode(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    try appendMarkdownInlineCodeDisplay(buf, gpa, s, true);
}

pub fn sortStrings(gpa: std.mem.Allocator, items: [][]const u8) void {
    _ = gpa;
    std.mem.sort([]const u8, items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);
}

/// Hex SHA-256 over a byte slice — deterministic policy/report identity.
pub fn sha256Hex(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(data);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (digest) |b| try out.print(gpa, "{x:0>2}", .{b});
    return try out.toOwnedSlice(gpa);
}

/// FNV-1a 64-bit hex — cheap deterministic string fingerprint.
pub fn fnv1a64Hex(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var h: u64 = 14695981039346656037;
    for (data) |c| {
        h ^= c;
        h *%= 1099511628211;
    }
    return try std.fmt.allocPrint(gpa, "{x:0>16}", .{h});
}

pub const FileIdentity = struct {
    device: u64,
    inode: u64,
};

pub const FileIdentityError = error{
    UnsupportedPlatform,
    IdentityUnavailable,
};

fn linuxDirIdentity(handle: std.posix.fd_t) FileIdentityError!FileIdentity {
    const linux = std.os.linux;
    const sys = if (builtin.link_libc) std.c else linux;
    while (true) {
        var stx = std.mem.zeroes(linux.Statx);
        const rc = sys.statx(handle, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return .{
                .device = (@as(u64, stx.dev_major) << 32) | @as(u64, stx.dev_minor),
                .inode = @intCast(stx.ino),
            },
            .INTR => continue,
            else => return error.IdentityUnavailable,
        }
    }
}

fn posixDirIdentity(handle: std.posix.fd_t) FileIdentityError!FileIdentity {
    while (true) {
        var st = std.mem.zeroes(std.posix.Stat);
        const rc = std.posix.system.fstat(handle, &st);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return .{
                .device = @intCast(st.dev),
                .inode = @intCast(st.ino),
            },
            .INTR => continue,
            else => return error.IdentityUnavailable,
        }
    }
}

/// Stable filesystem identity of an already-open directory. This is used only
/// for overlap decisions, never as report data. Device plus inode catches
/// case aliases, symlink aliases, and bind-mount aliases that lexical path
/// comparison cannot represent.
pub fn dirIdentity(dir: std.Io.Dir) FileIdentityError!FileIdentity {
    if (comptime builtin.os.tag == .linux) {
        return linuxDirIdentity(dir.handle);
    }
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) {
        return error.UnsupportedPlatform;
    }
    return posixDirIdentity(dir.handle);
}

/// Collect identities of `/` and every existing directory component of an
/// absolute path, including the final component when it exists as a directory.
/// The walk stops at the first missing/non-directory component. Open errors
/// other than absence are returned: an overlap check that cannot prove what it
/// is touching must fail closed instead of guessing.
pub fn existingPathIdentitiesAbs(io: std.Io, gpa: std.mem.Allocator, abs: []const u8) ![]FileIdentity {
    var identities: std.ArrayList(FileIdentity) = .empty;
    errdefer identities.deinit(gpa);

    var dir = std.Io.Dir.cwd().openDir(io, "/", .{}) catch return error.IdentityUnavailable;
    var dir_open = true;
    defer if (dir_open) dir.close(io);

    try identities.append(gpa, try dirIdentity(dir));
    var parts = std.mem.splitScalar(u8, abs, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".")) continue;
        const next = dir.openDir(io, part, .{}) catch |err| {
            if (err == error.FileNotFound or err == error.NotDir) break;
            return err;
        };
        dir.close(io);
        dir = next;
        try identities.append(gpa, try dirIdentity(dir));
    }
    dir_open = false;
    dir.close(io);
    return try identities.toOwnedSlice(gpa);
}

fn finalDirectoryIdentity(io: std.Io, abs: []const u8) !?FileIdentity {
    const st = std.Io.Dir.cwd().statFile(io, abs, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return null,
        else => return err,
    };
    if (st.kind != .directory) return null;
    var dir = std.Io.Dir.cwd().openDir(io, abs, .{ .follow_symlinks = false }) catch return error.IdentityUnavailable;
    defer dir.close(io);
    return try dirIdentity(dir);
}

/// True when two absolute paths overlap by filesystem identity in either
/// direction. The endpoint directory's identity is compared against the other
/// path's ancestor chain: if the content endpoint appears in the output chain,
/// output is the content directory or beneath it; if the output endpoint
/// appears in the content chain, content is the output directory or beneath
/// it. Missing final components cannot themselves alias an existing content
/// tree. Comparing endpoints this way deliberately does not treat shared
/// ancestors such as `/` or a common parent as overlap.
pub fn pathsOverlapFilesystem(io: std.Io, gpa: std.mem.Allocator, a_abs: []const u8, b_abs: []const u8) !bool {
    const a_ids = try existingPathIdentitiesAbs(io, gpa, a_abs);
    const b_ids = try existingPathIdentitiesAbs(io, gpa, b_abs);
    const a_final = (try finalDirectoryIdentity(io, a_abs)) orelse return false;
    const b_final = try finalDirectoryIdentity(io, b_abs);

    for (b_ids) |b_id| {
        if (a_final.device == b_id.device and a_final.inode == b_id.inode) return true;
    }
    if (b_final) |bf| {
        for (a_ids) |a_id| {
            if (bf.device == a_id.device and bf.inode == a_id.inode) return true;
        }
    }
    return false;
}

pub fn isSkippedDirName(name: []const u8) bool {
    const skip = [_][]const u8{
        ".git",
        ".DS_Store",
        "node_modules",
        "dist",
        ".cache",
        ".zig-cache",
        "zig-cache",
        "__pycache__",
    };
    for (skip) |s| {
        if (eql(name, s)) return true;
    }
    return false;
}

/// Open the directory at `path` one component at a time without following a
/// symlink at any component, not only the last one as `O_NOFOLLOW` does. An
/// absolute `path` starts at `/`, a relative one at `base`. Because each step
/// is relative to the previous descriptor, a concurrently swapped ancestor
/// cannot redirect the result. The caller owns the returned directory.
pub fn openDirNoFollow(io: std.Io, base: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenOptions) !std.Io.Dir {
    var opts = options;
    opts.follow_symlinks = false;
    var dir = try base.openDir(io, if (path.len > 0 and path[0] == '/') "/" else ".", opts);
    errdefer dir.close(io);
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (eql(part, ".")) continue;
        const next = try dir.openDir(io, part, opts);
        dir.close(io);
        dir = next;
    }
    return dir;
}

pub fn hasSymlinkComponent(io: std.Io, root: std.Io.Dir, rel: []const u8) bool {
    var checked: std.ArrayList(u8) = .empty;
    defer checked.deinit(std.heap.page_allocator);
    var parts = std.mem.splitScalar(u8, rel, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".")) continue;
        if (eql(part, "..")) return true;
        if (checked.items.len > 0) checked.append(std.heap.page_allocator, '/') catch return true;
        checked.appendSlice(std.heap.page_allocator, part) catch return true;
        var target: [std.fs.max_path_bytes]u8 = undefined;
        _ = root.readLink(io, checked.items, &target) catch continue;
        return true;
    }
    return false;
}

/// Refuse any existing path component of an **absolute** path that is a
/// symlink. Walks from the filesystem root so relative and absolute caller
/// values are inspected identically: the caller canonicalizes the value to a
/// lexical absolute path first, and this walker checks every component of
/// that path as it exists on disk. Components that do not exist yet cannot
/// be symlinks, so the walk stops at the first missing component.
pub fn hasSymlinkComponentAbs(io: std.Io, abs: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(io, "/", .{}) catch return true;
    var parts = std.mem.splitScalar(u8, abs, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".")) continue;
        var target: [std.fs.max_path_bytes]u8 = undefined;
        // readLink succeeds only when the component is a symlink; not-a-link
        // and missing components are errors and mean "keep walking".
        if (dir.readLink(io, part, &target)) |_| {
            dir.close(io);
            return true;
        } else |_| {}
        const next = dir.openDir(io, part, .{}) catch |err| {
            dir.close(io);
            // A missing component (or a non-directory) means the walk reached
            // the end of the existing path, so nothing below can be a symlink.
            // Any other error (e.g. permission denied) means safety cannot be
            // proven, so fail closed rather than ending the walk early.
            return err != error.FileNotFound and err != error.NotDir;
        };
        dir.close(io);
        dir = next;
    }
    dir.close(io);
    return false;
}
