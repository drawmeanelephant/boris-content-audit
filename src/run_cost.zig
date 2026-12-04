//! `run-cost.v1.json`: the noncanonical cost of one generic run.
//!
//! Wall-clock and CPU durations differ on every run, so this manifest is
//! written only with `--run-cost`, beside and never inside the byte-stable
//! documents. Nothing in `findings.v1.json` or `baseline.v1.json` depends on
//! it, and a disabled recorder never reads a clock.

const std = @import("std");
const util = @import("util.zig");
const Json = @import("json_writer.zig").Writer;

pub const format_id = "boris-content-audit-run-cost";
pub const schema_version: u32 = 1;
pub const file_name = "run-cost.v1.json";

pub const Phase = struct {
    /// `input`, `catalog`, `index`, `rule`, or `emit`.
    kind: []const u8,
    name: []const u8,
    wall_ns: u64,
    cpu_ns: u64,
};

pub const Mark = struct { wall: std.Io.Timestamp, cpu: std.Io.Timestamp };

pub const Recorder = struct {
    /// Null disables recording.
    io: ?std.Io = null,
    gpa: std.mem.Allocator = undefined,
    phases: std.ArrayList(Phase) = .empty,
    start: ?Mark = null,

    pub fn init(io: std.Io, gpa: std.mem.Allocator) Recorder {
        var r: Recorder = .{ .io = io, .gpa = gpa };
        r.start = r.begin();
        return r;
    }

    pub fn begin(self: *const Recorder) ?Mark {
        const io = self.io orelse return null;
        return .{ .wall = std.Io.Timestamp.now(io, .awake), .cpu = std.Io.Timestamp.now(io, .cpu_process) };
    }

    fn since(io: std.Io, mark: Mark) [2]u64 {
        return .{
            @intCast(@max(0, mark.wall.untilNow(io, .awake).toNanoseconds())),
            @intCast(@max(0, mark.cpu.untilNow(io, .cpu_process).toNanoseconds())),
        };
    }

    pub fn end(self: *Recorder, mark: ?Mark, kind: []const u8, name: []const u8) !void {
        const m = mark orelse return;
        const d = since(self.io.?, m);
        try self.phases.append(self.gpa, .{ .kind = kind, .name = name, .wall_ns = d[0], .cpu_ns = d[1] });
    }
};

/// What the run read and produced, for rates.
pub const Volume = struct {
    sources: u64,
    inspected: u64,
    source_bytes: u64,
    rules: u64,
    findings: u64,
    previous_findings: ?u64,
};

pub fn emit(gpa: std.mem.Allocator, rec: *const Recorder, volume: Volume) ![]u8 {
    const total = Recorder.since(rec.io.?, rec.start.?);
    var j: Json = .{ .gpa = gpa };
    try j.open('{');
    try j.field("format", format_id);
    try j.field("schema_version", schema_version);
    try j.field("canonical", false);
    try j.key("tool");
    try j.openCompact('{');
    try j.field("release_id", util.release_id);
    try j.field("version", util.audit_tool_version);
    try j.close('}');
    try j.key("volume");
    try j.openCompact('{');
    try j.field("sources", volume.sources);
    try j.field("inspected", volume.inspected);
    try j.field("source_bytes", volume.source_bytes);
    try j.field("rules", volume.rules);
    try j.field("findings", volume.findings);
    try j.key("previous_findings");
    if (volume.previous_findings) |n| try j.num(n) else try j.optStr(null);
    try j.close('}');
    try j.key("total");
    try j.openCompact('{');
    try j.field("wall_ns", total[0]);
    try j.field("cpu_ns", total[1]);
    try j.close('}');
    try j.key("phases");
    try j.open('[');
    for (rec.phases.items) |p| {
        try j.openCompact('{');
        try j.field("kind", p.kind);
        try j.field("name", p.name);
        try j.field("wall_ns", p.wall_ns);
        try j.field("cpu_ns", p.cpu_ns);
        try j.close('}');
    }
    try j.close(']');
    try j.close('}');
    try j.buf.append(gpa, '\n');
    return j.buf.toOwnedSlice(gpa);
}

test "a disabled recorder records nothing" {
    var rec: Recorder = .{};
    try std.testing.expect(rec.begin() == null);
    try rec.end(rec.begin(), "rule", "r");
    try std.testing.expectEqual(@as(usize, 0), rec.phases.items.len);
}
