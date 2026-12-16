//! Shallow Markdown source inspection over original bytes.
//!
//! The inspector classifies the body of one source into line-granular blocks
//! with exact byte and line spans and the heading section each belongs to.
//! It never renders, never builds an inline AST, and never rewrites bytes:
//! every span indexes the original file. It recognizes enough CommonMark
//! block structure to keep code, comments, and markup out of prose
//! measurements (fenced and indented code, HTML comments and blocks, ATX and
//! setext headings, block quotes, list items, pipe tables, thematic breaks).
//!
//! Malformed input is explicit, never fatal: an unclosed fence or comment
//! runs to end of file and is recorded as an issue, and a source that would
//! exceed the block or section bound stops at the bound with an issue.
//! Inspection is linear in the source size.

const std = @import("std");

pub const BlockKind = enum {
    heading,
    paragraph,
    blockquote,
    list_item,
    table,
    html,
    code,
    comment,

    pub fn jsonName(self: BlockKind) []const u8 {
        return @tagName(self);
    }

    pub fn parse(s: []const u8) ?BlockKind {
        return std.meta.stringToEnum(BlockKind, s);
    }
};

pub const BlockSet = std.EnumSet(BlockKind);

/// Prose blocks: the default scope for every generic module.
pub const default_blocks: BlockSet = .initMany(&.{ .paragraph, .blockquote, .list_item });

/// Version of the shared inspection semantics every module reads: block
/// classification, section paths, and the content mask. Bump it whenever
/// any of them can change for unchanged input. Rule instance digests cover
/// it, so a bump makes every rule instance explicitly not comparable with
/// earlier runs instead of reporting false new and resolved findings.
pub const semantics_version: u32 = 1;

pub const max_blocks_per_source: usize = 20_000;
pub const max_sections_per_source: usize = 4_096;
pub const max_section_title_bytes: usize = 256;

/// Byte span `[start, end)` into the original file, with the 1-based
/// inclusive line range it covers. `end` excludes the final line terminator.
pub const Span = struct {
    start: u32,
    end: u32,
    line_start: u32,
    line_end: u32,
};

pub const no_section: u32 = std.math.maxInt(u32);

pub const Section = struct {
    parent: u32,
    level: u8,
    /// Heading text, trimmed of markers, at most `max_section_title_bytes`
    /// (cut on a UTF-8 boundary). A view into the original bytes.
    title: []const u8,
};

pub const Block = struct {
    kind: BlockKind,
    span: Span,
    /// Innermost enclosing section, or `no_section` before any heading.
    section: u32,
};

pub const Issue = enum {
    unclosed_fence,
    unclosed_comment,
    block_limit,
    section_limit,
};

pub const IssueSet = std.EnumSet(Issue);

pub const Inspection = struct {
    /// The frontmatter region including both fences, when present.
    frontmatter: ?Span,
    /// From the first body byte to end of file.
    body: Span,
    blocks: []const Block,
    sections: []const Section,
    issues: IssueSet,

    /// Heading titles from outermost to innermost for `section`.
    pub fn sectionPath(self: *const Inspection, gpa: std.mem.Allocator, section: u32) ![]const []const u8 {
        var depth: usize = 0;
        var s = section;
        while (s != no_section) : (s = self.sections[s].parent) depth += 1;
        const path = try gpa.alloc([]const u8, depth);
        s = section;
        while (s != no_section) : (s = self.sections[s].parent) {
            depth -= 1;
            path[depth] = self.sections[s].title;
        }
        return path;
    }
};

pub const InspectError = error{ OutOfMemory, SourceTooLarge };

const Line = struct {
    start: u32,
    /// Excludes `\n` and a preceding `\r`.
    end: u32,
    number: u32,
};

const Open = struct {
    kind: BlockKind,
    span: Span,
    section: u32,
    /// Fenced code: fence character and length. 0 for indented code.
    fence_char: u8 = 0,
    fence_len: u32 = 0,
};

fn isSpace(c: u8) bool {
    return c == ' ' or c == '\t';
}

fn trimSpaces(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

const Indent = struct { columns: usize, bytes: usize };

fn indentOf(s: []const u8) Indent {
    var cols: usize = 0;
    var i: usize = 0;
    while (i < s.len and isSpace(s[i])) : (i += 1) {
        cols = if (s[i] == '\t') cols + 4 - (cols % 4) else cols + 1;
    }
    return .{ .columns = cols, .bytes = i };
}

fn runLen(s: []const u8, c: u8) usize {
    var n: usize = 0;
    while (n < s.len and s[n] == c) n += 1;
    return n;
}

const Fence = struct { char: u8, len: u32 };

fn fenceOpen(rest: []const u8) ?Fence {
    if (rest.len < 3 or (rest[0] != '`' and rest[0] != '~')) return null;
    const n = runLen(rest, rest[0]);
    if (n < 3) return null;
    if (rest[0] == '`' and std.mem.indexOfScalar(u8, rest[n..], '`') != null) return null;
    return .{ .char = rest[0], .len = @intCast(n) };
}

fn fenceCloses(rest: []const u8, fence_char: u8, fence_len: u32) bool {
    const n = runLen(rest, fence_char);
    return n >= fence_len and trimSpaces(rest[n..]).len == 0;
}

fn atxLevel(rest: []const u8) ?u8 {
    const n = runLen(rest, '#');
    if (n == 0 or n > 6) return null;
    if (n < rest.len and !isSpace(rest[n])) return null;
    return @intCast(n);
}

fn atxTitle(rest: []const u8, level: u8) []const u8 {
    var t = trimSpaces(rest[level..]);
    var end = t.len;
    while (end > 0 and t[end - 1] == '#') end -= 1;
    if (end == 0) return "";
    if (end < t.len and isSpace(t[end - 1])) t = trimSpaces(t[0..end]);
    return t;
}

fn isThematicBreak(rest: []const u8) bool {
    if (rest.len == 0 or (rest[0] != '-' and rest[0] != '*' and rest[0] != '_')) return false;
    var count: usize = 0;
    for (rest) |c| {
        if (c == rest[0]) {
            count += 1;
        } else if (!isSpace(c)) return false;
    }
    return count >= 3;
}

fn setextLevel(rest: []const u8) ?u8 {
    if (rest.len == 0 or (rest[0] != '=' and rest[0] != '-')) return null;
    const n = runLen(rest, rest[0]);
    if (trimSpaces(rest[n..]).len != 0) return null;
    return if (rest[0] == '=') 1 else 2;
}

/// Byte length of a list marker plus one following space, if `rest` opens a
/// list item.
fn listMarkerLen(rest: []const u8) ?usize {
    if (rest.len == 0) return null;
    var n: usize = 0;
    if (rest[0] == '-' or rest[0] == '*' or rest[0] == '+') {
        n = 1;
    } else {
        while (n < rest.len and n < 9 and std.ascii.isDigit(rest[n])) n += 1;
        if (n == 0 or n >= rest.len or (rest[n] != '.' and rest[n] != ')')) return null;
        n += 1;
    }
    if (n == rest.len) return n;
    if (!isSpace(rest[n])) return null;
    return n + 1;
}

/// CommonMark block-level tag names (HTML block start conditions 1 and 6).
const block_tags = std.StaticStringMap(void).initComptime(.{
    .{"address"},  .{"article"},    .{"aside"},  .{"base"},     .{"basefont"}, .{"blockquote"},
    .{"body"},     .{"caption"},    .{"center"}, .{"col"},      .{"colgroup"}, .{"dd"},
    .{"details"},  .{"dialog"},     .{"dir"},    .{"div"},      .{"dl"},       .{"dt"},
    .{"fieldset"}, .{"figcaption"}, .{"figure"}, .{"footer"},   .{"form"},     .{"frame"},
    .{"frameset"}, .{"h1"},         .{"h2"},     .{"h3"},       .{"h4"},       .{"h5"},
    .{"h6"},       .{"head"},       .{"header"}, .{"hr"},       .{"html"},     .{"iframe"},
    .{"legend"},   .{"li"},         .{"link"},   .{"main"},     .{"menu"},     .{"menuitem"},
    .{"nav"},      .{"noframes"},   .{"ol"},     .{"optgroup"}, .{"option"},   .{"p"},
    .{"param"},    .{"pre"},        .{"script"}, .{"search"},   .{"section"},  .{"style"},
    .{"summary"},  .{"table"},      .{"tbody"},  .{"td"},       .{"textarea"}, .{"tfoot"},
    .{"th"},       .{"thead"},      .{"title"},  .{"tr"},       .{"track"},    .{"ul"},
});

/// An HTML block starts with `<!`, a block-level tag, or a line holding only
/// one complete tag. Inline tags that begin a prose line (`<u>text</u> more`)
/// do not start an HTML block.
fn startsHtml(rest: []const u8) bool {
    if (rest.len < 2 or rest[0] != '<') return false;
    if (rest[1] == '!') return true;
    const name_start: usize = if (rest[1] == '/') 2 else 1;
    var n = name_start;
    while (n < rest.len and (std.ascii.isAlphanumeric(rest[n]) or rest[n] == '-')) n += 1;
    if (n == name_start or !std.ascii.isAlphabetic(rest[name_start])) return false;
    var lower: [16]u8 = undefined;
    if (n - name_start <= lower.len and block_tags.has(std.ascii.lowerString(&lower, rest[name_start..n]))) {
        return n == rest.len or isSpace(rest[n]) or rest[n] == '>' or rest[n] == '/';
    }
    const gt = std.mem.indexOfScalarPos(u8, rest, n, '>') orelse return false;
    return trimSpaces(std.mem.trimEnd(u8, rest[gt + 1 ..], "\r")).len == 0;
}

fn utf8Prefix(s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var end = max;
    while (end > 0 and (s[end] & 0xC0) == 0x80) end -= 1;
    return s[0..end];
}

const Builder = struct {
    gpa: std.mem.Allocator,
    bytes: []const u8,
    blocks: std.ArrayList(Block) = .empty,
    sections: std.ArrayList(Section) = .empty,
    current: u32 = no_section,
    open: ?Open = null,
    issues: IssueSet = .empty,
    full: bool = false,
    /// Inside a list: indented lines continue list content instead of
    /// opening indented code.
    in_list: bool = false,

    fn lineText(self: *const Builder, line: Line) []const u8 {
        return self.bytes[line.start..line.end];
    }

    fn close(self: *Builder) !void {
        const o = self.open orelse return;
        self.open = null;
        if (self.blocks.items.len >= max_blocks_per_source) {
            self.issues.insert(.block_limit);
            self.full = true;
            return;
        }
        try self.blocks.append(self.gpa, .{ .kind = o.kind, .span = o.span, .section = o.section });
    }

    fn start(self: *Builder, kind: BlockKind, line: Line) !void {
        try self.close();
        self.open = .{
            .kind = kind,
            .span = .{ .start = line.start, .end = line.end, .line_start = line.number, .line_end = line.number },
            .section = self.current,
        };
    }

    fn extend(self: *Builder, line: Line) void {
        self.open.?.span.end = line.end;
        self.open.?.span.line_end = line.number;
    }

    fn pushSection(self: *Builder, level: u8, title: []const u8) !void {
        var parent = self.current;
        while (parent != no_section and self.sections.items[parent].level >= level) parent = self.sections.items[parent].parent;
        if (self.sections.items.len >= max_sections_per_source) {
            self.issues.insert(.section_limit);
            self.current = parent;
            return;
        }
        try self.sections.append(self.gpa, .{ .parent = parent, .level = level, .title = utf8Prefix(title, max_section_title_bytes) });
        self.current = @intCast(self.sections.items.len - 1);
    }

    fn openKind(self: *const Builder) ?BlockKind {
        return if (self.open) |o| o.kind else null;
    }

    fn feed(self: *Builder, ln: Line) !void {
        const text = self.lineText(ln);
        if (self.open) |o| switch (o.kind) {
            .code => if (o.fence_char != 0) {
                const ind = indentOf(text);
                if (ind.columns <= 3 and fenceCloses(text[ind.bytes..], o.fence_char, o.fence_len)) {
                    self.extend(ln);
                    try self.close();
                } else self.extend(ln);
                return;
            },
            .comment => {
                self.extend(ln);
                if (std.mem.indexOf(u8, text, "-->") != null) try self.close();
                return;
            },
            else => {},
        };

        if (trimSpaces(text).len == 0) {
            try self.close();
            return;
        }

        const ind = indentOf(text);
        const lazy = if (self.openKind()) |k| (k == .paragraph or k == .blockquote or k == .list_item or k == .html) else false;
        if (ind.columns >= 4) {
            if (lazy or (self.openKind() == .code)) {
                self.extend(ln);
            } else if (self.in_list) {
                try self.start(.paragraph, ln);
            } else {
                try self.start(.code, ln);
            }
            return;
        }
        if (ind.columns < 2 and listMarkerLen(text[ind.bytes..]) == null) self.in_list = false;

        const rest = text[ind.bytes..];
        if (fenceOpen(rest)) |f| {
            try self.start(.code, ln);
            self.open.?.fence_char = f.char;
            self.open.?.fence_len = f.len;
            return;
        }
        if (std.mem.startsWith(u8, rest, "<!--")) {
            try self.start(.comment, ln);
            if (std.mem.indexOf(u8, rest[4..], "-->") != null) try self.close();
            return;
        }
        if (atxLevel(rest)) |level| {
            try self.close();
            try self.pushSection(level, atxTitle(rest, level));
            try self.start(.heading, ln);
            try self.close();
            return;
        }
        if (self.openKind() == .paragraph) {
            if (setextLevel(rest)) |level| {
                const first = self.open.?.span;
                const first_end = std.mem.indexOfScalarPos(u8, self.bytes, first.start, '\n') orelse first.end;
                try self.pushSection(level, trimSpaces(std.mem.trimEnd(u8, self.bytes[first.start..@min(first_end, first.end)], "\r")));
                self.open.?.kind = .heading;
                self.open.?.section = self.current;
                self.extend(ln);
                try self.close();
                return;
            }
        }
        if (isThematicBreak(rest)) {
            try self.close();
            return;
        }
        if (rest[0] == '>') {
            if (self.openKind() == .blockquote) self.extend(ln) else try self.start(.blockquote, ln);
            return;
        }
        if (listMarkerLen(rest) != null) {
            self.in_list = true;
            try self.start(.list_item, ln);
            return;
        }
        if (rest[0] == '|') {
            if (self.openKind() == .table) self.extend(ln) else try self.start(.table, ln);
            return;
        }
        if (startsHtml(rest) and !lazy) {
            try self.start(.html, ln);
            return;
        }
        if (lazy) self.extend(ln) else try self.start(.paragraph, ln);
    }
};

pub fn lineNumberAt(bytes: []const u8, offset: usize) u32 {
    return @intCast(std.mem.count(u8, bytes[0..offset], "\n") + 1);
}

/// Inspect one source. `body_offset` is the first body byte as reported by
/// the frontmatter parser (0 when there is no frontmatter).
pub fn inspect(gpa: std.mem.Allocator, bytes: []const u8, body_offset: usize) InspectError!Inspection {
    if (bytes.len >= std.math.maxInt(u32)) return error.SourceTooLarge;
    std.debug.assert(body_offset <= bytes.len);
    const body_line = lineNumberAt(bytes, body_offset);
    var b: Builder = .{ .gpa = gpa, .bytes = bytes };
    var pos: usize = body_offset;
    var number = body_line;
    var last_line = body_line;
    while (pos < bytes.len and !b.full) : (number += 1) {
        const nl = std.mem.indexOfScalarPos(u8, bytes, pos, '\n') orelse bytes.len;
        var end = nl;
        if (end > pos and bytes[end - 1] == '\r') end -= 1;
        try b.feed(.{ .start = @intCast(pos), .end = @intCast(end), .number = number });
        last_line = number;
        pos = nl + 1;
    }
    if (b.open) |o| switch (o.kind) {
        .code => if (o.fence_char != 0) b.issues.insert(.unclosed_fence),
        .comment => b.issues.insert(.unclosed_comment),
        else => {},
    };
    try b.close();
    return .{
        .frontmatter = if (body_offset == 0) null else .{ .start = 0, .end = @intCast(body_offset), .line_start = 1, .line_end = body_line - 1 },
        .body = .{ .start = @intCast(body_offset), .end = @intCast(bytes.len), .line_start = body_line, .line_end = last_line },
        .blocks = try b.blocks.toOwnedSlice(gpa),
        .sections = try b.sections.toOwnedSlice(gpa),
        .issues = b.issues,
    };
}

// ---------------------------------------------------------------------------
// Content mask
// ---------------------------------------------------------------------------

/// A copy of `bytes` in which every byte that is not visible prose content
/// is replaced by a space, so offsets in the mask are offsets in the source.
/// Outside blocks everything except `\n` is masked. Code (except fence lines),
/// comment, and HTML blocks are kept verbatim. In other blocks, block markers (heading `#`,
/// setext underlines, quote `>`, list markers, table pipes and delimiter
/// rows), inline code spans, inline HTML and comments, autolinks, link
/// destinations, wiki-link targets, and backslashes of escapes are masked.
/// Emphasis markers are kept; consumers decide how to treat them.
pub fn contentMask(gpa: std.mem.Allocator, bytes: []const u8, insp: *const Inspection) ![]u8 {
    const mask = try gpa.alloc(u8, bytes.len);
    for (bytes, mask) |c, *m| m.* = if (c == '\n') '\n' else ' ';
    for (insp.blocks) |blk| {
        const s = blk.span.start;
        const e = blk.span.end;
        @memcpy(mask[s..e], bytes[s..e]);
        switch (blk.kind) {
            .code => {
                maskFenceLines(bytes, mask, s, e);
                continue;
            },
            .comment, .html => continue,
            .heading => maskHeading(bytes, mask, s, e),
            .blockquote => maskEachLine(bytes, mask, s, e, maskQuotePrefix),
            .list_item => maskListMarker(bytes, mask, s),
            .table => maskEachLine(bytes, mask, s, e, maskTableLine),
            .paragraph => {},
        }
        try maskInline(bytes, mask, s, e, null);
    }
    return mask;
}

pub const InlineKind = enum {
    code_span,
    html,
    comment,
    autolink,
    wiki_link,
    link,
    image,
    reference_link,
    reference_definition,
};

/// One inline construct the content mask hides or unwraps, with its whole
/// span and, for links, the span of its target as written.
pub const Inline = struct {
    kind: InlineKind,
    block: u32,
    start: u32,
    end: u32,
    target_start: u32 = 0,
    target_end: u32 = 0,
};

const InlineSink = struct {
    gpa: std.mem.Allocator,
    list: *std.ArrayList(Inline),
    block: u32,

    fn add(self: *InlineSink, kind: InlineKind, start: usize, end: usize, target_start: usize, target_end: usize) !void {
        try self.list.append(self.gpa, .{ .kind = kind, .block = self.block, .start = @intCast(start), .end = @intCast(end), .target_start = @intCast(target_start), .target_end = @intCast(target_end) });
    }
};

/// Every inline construct in the blocks whose inline content the mask
/// reads (not code, comment, or HTML blocks), in source order, plus
/// reference definitions (`[label]: target` lines in paragraphs). It runs
/// the same inline scan as `contentMask`, so the two always agree.
/// `scratch` must hold at least `bytes.len` bytes.
pub fn inlineElements(gpa: std.mem.Allocator, bytes: []const u8, insp: *const Inspection, scratch: []u8) ![]const Inline {
    var list: std.ArrayList(Inline) = .empty;
    for (insp.blocks, 0..) |blk, bi| {
        const s = blk.span.start;
        const e = blk.span.end;
        switch (blk.kind) {
            .code, .comment, .html => continue,
            else => {},
        }
        var sink: InlineSink = .{ .gpa = gpa, .list = &list, .block = @intCast(bi) };
        const first = list.items.len;
        if (blk.kind == .paragraph) try referenceDefinitions(bytes, s, e, &sink);
        try maskInline(bytes, scratch, s, e, &sink);
        std.mem.sort(Inline, list.items[first..], {}, struct {
            fn less(_: void, a: Inline, b: Inline) bool {
                return a.start < b.start;
            }
        }.less);
    }
    return list.toOwnedSlice(gpa);
}

/// `[label]: target` lines, with up to three leading spaces.
fn referenceDefinitions(bytes: []const u8, s: usize, e: usize, sink: *InlineSink) !void {
    var pos = s;
    while (pos < e) {
        const le = lineEnd(bytes, pos, e);
        defer pos = le + 1;
        const line = std.mem.trimEnd(u8, bytes[pos..le], "\r");
        const ind = indentOf(line);
        if (ind.columns > 3 or ind.bytes >= line.len or line[ind.bytes] != '[') continue;
        const close = std.mem.indexOfAnyPos(u8, line, ind.bytes + 1, "[]") orelse continue;
        if (line[close] != ']' or close == ind.bytes + 1 or close + 1 >= line.len or line[close + 1] != ':') continue;
        var t = close + 2;
        while (t < line.len and isSpace(line[t])) t += 1;
        var te = t;
        while (te < line.len and !isSpace(line[te])) te += 1;
        if (te == t) continue;
        try sink.add(.reference_definition, pos + ind.bytes, pos + line.len, pos + t, pos + te);
    }
}

/// `<scheme:…>` or `<local@host>` with no spaces: an autolink, not HTML.
fn isAutolink(inner: []const u8) bool {
    if (std.mem.indexOfAny(u8, inner, " \t") != null) return false;
    if (std.mem.indexOfScalar(u8, inner, '@') != null) return true;
    const colon = std.mem.indexOfScalar(u8, inner, ':') orelse return false;
    if (colon < 2 or colon > 32) return false;
    for (inner[0..colon]) |c| if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '.' or c == '-')) return false;
    return true;
}

fn blank(mask: []u8, from: usize, to: usize) void {
    for (mask[from..to]) |*m| {
        if (m.* != '\n') m.* = ' ';
    }
}

fn lineEnd(bytes: []const u8, from: usize, limit: usize) usize {
    return std.mem.indexOfScalarPos(u8, bytes[0..limit], from, '\n') orelse limit;
}

fn maskEachLine(bytes: []const u8, mask: []u8, s: usize, e: usize, comptime f: fn ([]const u8, []u8, usize, usize) void) void {
    var pos = s;
    while (pos < e) {
        const le = lineEnd(bytes, pos, e);
        f(bytes, mask, pos, le);
        pos = le + 1;
    }
}

/// Fence lines are markup; the code between them stays verbatim.
fn maskFenceLines(bytes: []const u8, mask: []u8, s: usize, e: usize) void {
    const first_end = lineEnd(bytes, s, e);
    const first = bytes[s..first_end];
    const f = fenceOpen(first[indentOf(first).bytes..]) orelse return;
    blank(mask, s, first_end);
    if (first_end >= e) return;
    const last_start = (std.mem.lastIndexOfScalar(u8, bytes[s..e], '\n') orelse return) + s + 1;
    const last = bytes[last_start..e];
    if (fenceCloses(last[indentOf(last).bytes..], f.char, f.len)) blank(mask, last_start, e);
}

fn maskQuotePrefix(bytes: []const u8, mask: []u8, s: usize, e: usize) void {
    var i = s;
    while (true) {
        while (i < e and isSpace(bytes[i])) i += 1;
        if (i >= e or bytes[i] != '>') break;
        i += 1;
        if (i < e and bytes[i] == ' ') i += 1;
        blank(mask, s, i);
    }
}

fn maskTableLine(bytes: []const u8, mask: []u8, s: usize, e: usize) void {
    const text = bytes[s..e];
    const delimiter_row = for (text) |c| {
        if (c != '|' and c != '-' and c != ':' and !isSpace(c) and c != '\r') break false;
    } else true;
    if (delimiter_row) return blank(mask, s, e);
    for (text, s..) |c, i| {
        if (c == '|' and (i == s or bytes[i - 1] != '\\')) mask[i] = ' ';
    }
}

fn maskListMarker(bytes: []const u8, mask: []u8, s: usize) void {
    const le = lineEnd(bytes, s, bytes.len);
    const ind = indentOf(bytes[s..le]);
    const n = listMarkerLen(bytes[s + ind.bytes .. le]) orelse 0;
    blank(mask, s, s + ind.bytes + n);
}

fn maskHeading(bytes: []const u8, mask: []u8, s: usize, e: usize) void {
    const le = lineEnd(bytes, s, e);
    const first = std.mem.trimEnd(u8, bytes[s..le], "\r");
    const ind = indentOf(first);
    const rest = first[ind.bytes..];
    if (atxLevel(rest)) |level| {
        const title = atxTitle(rest, level);
        if (title.len == 0) return blank(mask, s, le);
        const t0 = @intFromPtr(title.ptr) - @intFromPtr(bytes.ptr);
        blank(mask, s, t0);
        blank(mask, t0 + title.len, le);
        return;
    }
    // Setext: mask the underline (last line).
    var last = s;
    var pos = s;
    while (pos < e) {
        last = pos;
        pos = lineEnd(bytes, pos, e) + 1;
    }
    blank(mask, last, e);
}

fn indexOfBounded(bytes: []const u8, from: usize, to: usize, needle: []const u8) ?usize {
    if (from >= to) return null;
    return std.mem.indexOfPos(u8, bytes[0..to], from, needle);
}

/// Inline masking in `[s, e)`. Every search either succeeds and the cursor
/// jumps past the match, or stops at the next opener of its own kind (or a
/// memoized failure), so the pass is linear in the block size.
fn maskInline(bytes: []const u8, mask: []u8, s: usize, e: usize, sink: ?*InlineSink) !void {
    var backtick_fail: [33]usize = @splat(std.math.maxInt(usize));
    var comment_fail = false;
    var i = s;
    while (i < e) {
        const c = bytes[i];
        switch (c) {
            '\\' => {
                if (i + 1 < e and std.ascii.isPrint(bytes[i + 1]) and !std.ascii.isAlphanumeric(bytes[i + 1]) and bytes[i + 1] != ' ') {
                    mask[i] = ' ';
                    i += 2;
                    continue;
                }
            },
            '`' => {
                const n = runLen(bytes[i..e], '`');
                if (n <= 32 and i >= backtick_fail[n]) {
                    i += n;
                    continue;
                }
                var j = i + n;
                const close: ?usize = while (j < e) {
                    if (bytes[j] != '`') {
                        j += 1;
                        continue;
                    }
                    const m = runLen(bytes[j..e], '`');
                    if (m == n) break j;
                    j += m;
                } else null;
                if (close) |k| {
                    blank(mask, i, k + n);
                    if (sink) |sk| try sk.add(.code_span, i, k + n, 0, 0);
                    i = k + n;
                } else {
                    if (n <= 32) backtick_fail[n] = i;
                    i += n;
                }
                continue;
            },
            '<' => {
                if (!comment_fail and std.mem.startsWith(u8, bytes[i..e], "<!--")) {
                    if (indexOfBounded(bytes, i + 4, e, "-->")) |k| {
                        blank(mask, i, k + 3);
                        if (sink) |sk| try sk.add(.comment, i, k + 3, 0, 0);
                        i = k + 3;
                        continue;
                    }
                    comment_fail = true;
                } else if (i + 1 < e and (std.ascii.isAlphabetic(bytes[i + 1]) or bytes[i + 1] == '/')) {
                    var j = i + 1;
                    while (j < e and bytes[j] != '>' and bytes[j] != '<' and bytes[j] != '\n') j += 1;
                    if (j < e and bytes[j] == '>') {
                        blank(mask, i, j + 1);
                        if (sink) |sk| {
                            if (isAutolink(bytes[i + 1 .. j])) try sk.add(.autolink, i, j + 1, i + 1, j) else try sk.add(.html, i, j + 1, 0, 0);
                        }
                        i = j + 1;
                        continue;
                    }
                }
            },
            '[' => {
                if (i + 1 < e and bytes[i + 1] == '[') {
                    var j = i + 2;
                    while (j + 1 < e and bytes[j] != '[' and bytes[j] != '\n' and !(bytes[j] == ']' and bytes[j + 1] == ']')) j += 1;
                    if (j + 1 < e and bytes[j] == ']' and bytes[j + 1] == ']') {
                        const pipe = std.mem.indexOfScalarPos(u8, bytes[0..j], i + 2, '|');
                        blank(mask, i, if (pipe) |p| p + 1 else i + 2);
                        blank(mask, j, j + 2);
                        if (sink) |sk| try sk.add(.wiki_link, i, j + 2, i + 2, pipe orelse j);
                        i = j + 2;
                        continue;
                    }
                } else {
                    var j = i + 1;
                    while (j < e and bytes[j] != ']' and bytes[j] != '[') j += 1;
                    if (j + 1 < e and bytes[j] == ']' and (bytes[j + 1] == '(' or bytes[j + 1] == '[')) {
                        const closer: u8 = if (bytes[j + 1] == '(') ')' else ']';
                        var k = j + 2;
                        while (k < e and bytes[k] != closer and bytes[k] != '[' and bytes[k] != ']' and !std.ascii.isWhitespace(bytes[k])) k += 1;
                        if (k < e and bytes[k] == closer) {
                            if (sink) |sk| {
                                const image = i > s and bytes[i - 1] == '!';
                                const kind: InlineKind = if (closer == ']') .reference_link else if (image) .image else .link;
                                // `[text][]` names its own text.
                                const empty_ref = closer == ']' and k == j + 2;
                                try sk.add(kind, if (image and closer == ')') i - 1 else i, k + 1, if (empty_ref) i + 1 else j + 2, if (empty_ref) j else k);
                            }
                            if (i > s and bytes[i - 1] == '!') mask[i - 1] = ' ';
                            mask[i] = ' ';
                            blank(mask, j, k + 1);
                            i = k + 1;
                            continue;
                        }
                    }
                }
            },
            else => {},
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn spanText(bytes: []const u8, span: Span) []const u8 {
    return bytes[span.start..span.end];
}

fn expectBlocks(a: std.mem.Allocator, src: []const u8, body_offset: usize, expected: []const struct { BlockKind, []const u8, u32, u32 }) !Inspection {
    const insp = try inspect(a, src, body_offset);
    errdefer {
        for (insp.blocks) |blk| std.debug.print("{s} {d}-{d} \"{s}\"\n", .{ @tagName(blk.kind), blk.span.line_start, blk.span.line_end, spanText(src, blk.span) });
    }
    try std.testing.expectEqual(expected.len, insp.blocks.len);
    for (expected, insp.blocks) |want, got| {
        try std.testing.expectEqual(want[0], got.kind);
        try std.testing.expectEqualStrings(want[1], spanText(src, got.span));
        try std.testing.expectEqual(want[2], got.span.line_start);
        try std.testing.expectEqual(want[3], got.span.line_end);
    }
    return insp;
}

test "frontmatter and body are separated with absolute spans" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src = "---\ntitle: T\n---\n\n# Title\n\nFirst line\nsecond line\n";
    const insp = try expectBlocks(arena.allocator(), src, 17, &.{
        .{ .heading, "# Title", 5, 5 },
        .{ .paragraph, "First line\nsecond line", 7, 8 },
    });
    try std.testing.expectEqual(Span{ .start = 0, .end = 17, .line_start = 1, .line_end = 3 }, insp.frontmatter.?);
    try std.testing.expectEqual(@as(u32, 4), insp.body.line_start);
    try std.testing.expectEqual(@as(u32, 8), insp.body.line_end);
}

test "section paths follow heading levels including setext" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = "# Top #\n\nIntro\n\n## Sub\n\ntext\n\nOther\n-----\n\nmore\n\n# Next\n\nend\n";
    const insp = try inspect(a, src, 0);
    const want = [_][]const []const u8{
        &.{"Top"},            &.{"Top"},
        &.{ "Top", "Sub" },   &.{ "Top", "Sub" },
        &.{ "Top", "Other" }, &.{ "Top", "Other" },
        &.{"Next"},           &.{"Next"},
    };
    try std.testing.expectEqual(want.len, insp.blocks.len);
    for (insp.blocks, want) |blk, path| {
        const got = try insp.sectionPath(a, blk.section);
        try std.testing.expectEqual(path.len, got.len);
        for (path, got) |p, g| try std.testing.expectEqualStrings(p, g);
    }
    try std.testing.expectEqual(BlockKind.heading, insp.blocks[4].kind);
    try std.testing.expectEqualStrings("Other\n-----", spanText(src, insp.blocks[4].span));
}

test "code fences, comments, and html are classified, not prose" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\Prose one.
        \\```zig
        \\const x = "not prose";
        \\
        \\```
        \\~~~
        \\tilde
        \\~~~
        \\<!-- single -->
        \\<!--
        \\multi
        \\-->
        \\<div>
        \\html
        \\</div>
        \\
        \\    indented code
        \\
        \\Prose two.
    ;
    _ = try expectBlocks(arena.allocator(), src, 0, &.{
        .{ .paragraph, "Prose one.", 1, 1 },
        .{ .code, "```zig\nconst x = \"not prose\";\n\n```", 2, 5 },
        .{ .code, "~~~\ntilde\n~~~", 6, 8 },
        .{ .comment, "<!-- single -->", 9, 9 },
        .{ .comment, "<!--\nmulti\n-->", 10, 12 },
        .{ .html, "<div>\nhtml\n</div>", 13, 15 },
        .{ .code, "    indented code", 17, 17 },
        .{ .paragraph, "Prose two.", 19, 19 },
    });
}

test "inline tags that open a prose line stay prose" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    _ = try expectBlocks(arena.allocator(), "<u>Old</u> got lost  \nAnd blamed it  \n\n<sub>NOTE</sub>  \n\n<br>\n\n<section class=\"x\">\nraw\n", 0, &.{
        .{ .paragraph, "<u>Old</u> got lost  \nAnd blamed it  ", 1, 2 },
        .{ .paragraph, "<sub>NOTE</sub>  ", 4, 4 },
        .{ .html, "<br>", 6, 6 },
        .{ .html, "<section class=\"x\">\nraw", 8, 9 },
    });
}

test "quotes, list items, tables, and thematic breaks" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\> quoted line
        \\lazy continuation
        \\> more
        \\
        \\- one
        \\- two
        \\    continued
        \\1. ordered
        \\
        \\    after blank in list
        \\
        \\---
        \\| a | b |
        \\|---|---|
        \\| 1 | 2 |
        \\***
    ;
    _ = try expectBlocks(arena.allocator(), src, 0, &.{
        .{ .blockquote, "> quoted line\nlazy continuation\n> more", 1, 3 },
        .{ .list_item, "- one", 5, 5 },
        .{ .list_item, "- two\n    continued", 6, 7 },
        .{ .list_item, "1. ordered", 8, 8 },
        .{ .paragraph, "    after blank in list", 10, 10 },
        .{ .table, "| a | b |\n|---|---|\n| 1 | 2 |", 13, 15 },
    });
}

test "crlf spans exclude carriage returns and a missing final newline is fine" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src = "---\r\nid: x\r\n---\r\nLine one\r\nline two\r\n\r\nlast";
    _ = try expectBlocks(arena.allocator(), src, 17, &.{
        .{ .paragraph, "Line one\r\nline two", 4, 5 },
        .{ .paragraph, "last", 7, 7 },
    });
}

test "unclosed fence and comment run to end of file with an issue" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const fence = try inspect(arena.allocator(), "text\n```\ncode\n\nmore", 0);
    try std.testing.expect(fence.issues.contains(.unclosed_fence));
    try std.testing.expectEqual(BlockKind.code, fence.blocks[1].kind);
    try std.testing.expectEqual(@as(u32, 5), fence.blocks[1].span.line_end);
    const comment = try inspect(arena.allocator(), "<!-- open\n\nstill comment", 0);
    try std.testing.expect(comment.issues.contains(.unclosed_comment));
    try std.testing.expectEqual(@as(usize, 1), comment.blocks.len);
}

test "pathological block counts stop at the bound with an issue" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = try a.alloc(u8, (max_blocks_per_source + 10) * 3);
    for (0..max_blocks_per_source + 10) |i| @memcpy(src[i * 3 ..][0..3], "a\n\n");
    const insp = try inspect(a, src, 0);
    try std.testing.expectEqual(max_blocks_per_source, insp.blocks.len);
    try std.testing.expect(insp.issues.contains(.block_limit));

    var headings: std.ArrayList(u8) = .empty;
    for (0..max_sections_per_source + 5) |_| try headings.appendSlice(a, "# h\n");
    const many = try inspect(a, headings.items, 0);
    try std.testing.expectEqual(max_sections_per_source, many.sections.len);
    try std.testing.expect(many.issues.contains(.section_limit));
}

fn expectMask(src: []const u8, want: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const insp = try inspect(a, src, 0);
    try std.testing.expectEqualStrings(want, try contentMask(a, src, &insp));
}

test "content mask keeps offsets and hides markup" {
    try expectMask("## Head ##\n", "   Head   \n");
    try expectMask("> quoted `code` text\n", "  quoted        text\n");
    try expectMask("- item [link](http://x) and [[a/b|label]] or [[c]]\n", "  item  link            and       label   or   c  \n");
    try expectMask("Text <!-- hidden --> and <br> \\* end\n", "Text                 and       * end\n");
    try expectMask("```zig\n`kept`\n```\n", "      \n`kept`\n   \n");
    try expectMask("    indented `kept`\n", "    indented `kept`\n");
    try expectMask("| a | b |\n|---|---|\n", "  a   b  \n         \n");
    try expectMask("Title\n=====\n", "Title\n     \n");
    try expectMask("unclosed `tick and [bracket\n", "unclosed `tick and [bracket\n");
}

test "inline masking is linear on adversarial openers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const n = 200_000;
    const src = try a.alloc(u8, n * 4);
    for (0..n) |i| @memcpy(src[i * 4 ..][0..4], "`[a(");
    const insp = try inspect(a, src, 0);
    const mask = try contentMask(a, src, &insp);
    try std.testing.expectEqual(src.len, mask.len);
}
