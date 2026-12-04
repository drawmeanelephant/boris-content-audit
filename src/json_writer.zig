//! Minimal deterministic JSON writer shared by the generic-mode documents.

const std = @import("std");
const util = @import("util.zig");

/// Minimal pretty JSON writer: two-space indentation, with an optional
/// compact (single-line) mode for small leaf objects such as occurrences.
pub const Writer = struct {
    gpa: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,
    depth: usize = 0,
    first: bool = true,
    after_key: bool = false,
    compact_from: usize = std.math.maxInt(usize),

    pub fn pre(self: *Writer) !void {
        if (self.after_key) {
            self.after_key = false;
            return;
        }
        if (self.depth > 0) {
            if (self.depth > self.compact_from) {
                if (!self.first) try self.buf.appendSlice(self.gpa, ", ");
            } else {
                if (!self.first) try self.buf.append(self.gpa, ',');
                try self.newline();
            }
        }
        self.first = false;
    }

    pub fn newline(self: *Writer) !void {
        try self.buf.append(self.gpa, '\n');
        try self.buf.appendNTimes(self.gpa, ' ', self.depth * 2);
    }

    pub fn open(self: *Writer, c: u8) !void {
        try self.pre();
        try self.buf.append(self.gpa, c);
        self.depth += 1;
        self.first = true;
    }

    pub fn openCompact(self: *Writer, c: u8) !void {
        try self.open(c);
        if (self.compact_from == std.math.maxInt(usize)) self.compact_from = self.depth - 1;
    }

    pub fn close(self: *Writer, c: u8) !void {
        self.depth -= 1;
        if (self.depth == self.compact_from) {
            self.compact_from = std.math.maxInt(usize);
        } else if (!self.first and self.depth < self.compact_from) {
            try self.newline();
        }
        try self.buf.append(self.gpa, c);
        self.first = false;
    }

    pub fn key(self: *Writer, k: []const u8) !void {
        try self.pre();
        try util.appendJsonString(&self.buf, self.gpa, k);
        try self.buf.appendSlice(self.gpa, ": ");
        self.after_key = true;
    }

    pub fn str(self: *Writer, s: []const u8) !void {
        try self.pre();
        try util.appendJsonString(&self.buf, self.gpa, s);
    }

    pub fn optStr(self: *Writer, s: ?[]const u8) !void {
        if (s) |v| return self.str(v);
        try self.pre();
        try self.buf.appendSlice(self.gpa, "null");
    }

    pub fn num(self: *Writer, n: u64) !void {
        try self.pre();
        try self.buf.print(self.gpa, "{d}", .{n});
    }

    /// A signed integer (deltas can be negative).
    pub fn int(self: *Writer, n: i64) !void {
        try self.pre();
        try self.buf.print(self.gpa, "{d}", .{n});
    }

    pub fn boolean(self: *Writer, b: bool) !void {
        try self.pre();
        try self.buf.appendSlice(self.gpa, if (b) "true" else "false");
    }

    pub fn field(self: *Writer, k: []const u8, v: anytype) !void {
        try self.key(k);
        switch (@typeInfo(@TypeOf(v))) {
            .bool => try self.boolean(v),
            .int, .comptime_int => try self.num(v),
            .optional => try self.optStr(v),
            else => try self.str(v),
        }
    }
};

test "json writer layout is stable" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var j: Writer = .{ .gpa = arena.allocator() };
    try j.open('{');
    try j.field("a", @as(u64, 1));
    try j.key("b");
    try j.open('[');
    try j.openCompact('{');
    try j.field("x", "y");
    try j.key("z");
    try j.open('[');
    try j.close(']');
    try j.close('}');
    try j.close(']');
    try j.key("e");
    try j.open('[');
    try j.close(']');
    try j.field("n", @as(?[]const u8, null));
    try j.close('}');
    try std.testing.expectEqualStrings(
        \\{
        \\  "a": 1,
        \\  "b": [
        \\    {"x": "y", "z": []}
        \\  ],
        \\  "e": [],
        \\  "n": null
        \\}
    , j.buf.items);
}
