//! `run-cost.v1.json`: the noncanonical cost of one generic run.
//!
//! Wall-clock and CPU durations differ on every run, so this manifest is
//! written only with `--run-cost`, beside and never inside the byte-stable
//! documents. Nothing in `findings.v1.json` or `baseline.v1.json` depends on
//! it, and a disabled recorder never reads a clock.

const std = @import("std");
const builtin = @import("builtin");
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
    /// Bytes requested from the run allocator during the phase.
    alloc_bytes: u64 = 0,
    /// Process resident-set high-water mark when the phase ended.
    peak_rss_bytes: ?u64 = null,
    /// Rule phases: the module the rule runs.
    module: ?[]const u8 = null,
};

/// Wraps the run allocator and counts every byte requested through it, so
/// each phase can report what it allocated. Only installed with
/// `--run-cost`; a run without the flag allocates exactly as before.
pub const Counter = struct {
    child: std.mem.Allocator,
    requested: u64 = 0,

    pub fn allocator(self: *Counter) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, alignment, ra) orelse return null;
        self.requested += len;
        return p;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ra)) return false;
        if (new_len > memory.len) self.requested += new_len - memory.len;
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(memory, alignment, new_len, ra) orelse return null;
        if (new_len > memory.len) self.requested += new_len - memory.len;
        return p;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ra);
    }
};

/// The process's peak resident set in bytes, or null where the platform
/// does not report it.
pub fn peakRssBytes() ?u64 {
    switch (builtin.os.tag) {
        .linux, .macos, .freebsd, .netbsd, .openbsd, .dragonfly, .illumos => {},
        else => return null,
    }
    const ru = std.posix.getrusage(std.posix.rusage.SELF);
    const raw: u64 = @intCast(@max(0, ru.maxrss));
    // Darwin reports bytes; the others report KiB.
    return if (builtin.os.tag == .macos) raw else raw * 1024;
}

pub const Mark = struct { wall: std.Io.Timestamp, cpu: std.Io.Timestamp, requested: u64 };

pub const Recorder = struct {
    /// Null disables recording.
    io: ?std.Io = null,
    gpa: std.mem.Allocator = undefined,
    /// Counts the run allocator's requests; null records no memory.
    counter: ?*const Counter = null,
    phases: std.ArrayList(Phase) = .empty,
    start: ?Mark = null,

    pub fn init(io: std.Io, gpa: std.mem.Allocator) Recorder {
        var r: Recorder = .{ .io = io, .gpa = gpa };
        r.start = r.begin();
        return r;
    }

    fn requested(self: *const Recorder) u64 {
        return if (self.counter) |c| c.requested else 0;
    }

    pub fn begin(self: *const Recorder) ?Mark {
        const io = self.io orelse return null;
        return .{ .wall = std.Io.Timestamp.now(io, .awake), .cpu = std.Io.Timestamp.now(io, .cpu_process), .requested = self.requested() };
    }

    fn since(io: std.Io, mark: Mark) [2]u64 {
        return .{
            @intCast(@max(0, mark.wall.untilNow(io, .awake).toNanoseconds())),
            @intCast(@max(0, mark.cpu.untilNow(io, .cpu_process).toNanoseconds())),
        };
    }

    pub fn end(self: *Recorder, mark: ?Mark, kind: []const u8, name: []const u8) !void {
        return self.endModule(mark, kind, name, null);
    }

    pub fn endModule(self: *Recorder, mark: ?Mark, kind: []const u8, name: []const u8, module: ?[]const u8) !void {
        const m = mark orelse return;
        const d = since(self.io.?, m);
        try self.phases.append(self.gpa, .{
            .kind = kind,
            .name = name,
            .wall_ns = d[0],
            .cpu_ns = d[1],
            .alloc_bytes = self.requested() - m.requested,
            .peak_rss_bytes = peakRssBytes(),
            .module = module,
        });
    }
};

/// One planned index: how many corpus-wide constructions it had and how
/// many rules read it (directly or through a dependent index).
pub const IndexUse = struct { name: []const u8, builds: u32, consumers: u32 };

/// What the run read and produced, for rates.
pub const Volume = struct {
    sources: u64,
    inspected: u64,
    source_bytes: u64,
    rules: u64,
    findings: u64,
    previous_findings: ?u64,
};

fn optNum(j: *Json, name: []const u8, v: ?u64) !void {
    try j.key(name);
    if (v) |n| try j.num(n) else try j.optStr(null);
}

const ModuleCost = struct { module: []const u8, rules: u64 = 0, wall_ns: u64 = 0, cpu_ns: u64 = 0, alloc_bytes: u64 = 0 };

/// Rule phases summed per module, in first-appearance (rule) order.
fn moduleCosts(gpa: std.mem.Allocator, phases: []const Phase) ![]const ModuleCost {
    var out: std.ArrayList(ModuleCost) = .empty;
    for (phases) |p| {
        const m = p.module orelse continue;
        const row = for (out.items) |*r| {
            if (util.eql(r.module, m)) break r;
        } else blk: {
            try out.append(gpa, .{ .module = m });
            break :blk &out.items[out.items.len - 1];
        };
        row.rules += 1;
        row.wall_ns += p.wall_ns;
        row.cpu_ns += p.cpu_ns;
        row.alloc_bytes += p.alloc_bytes;
    }
    return out.items;
}

pub fn emit(gpa: std.mem.Allocator, rec: *const Recorder, volume: Volume, index_uses: []const IndexUse) ![]u8 {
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
    try j.field("alloc_bytes", rec.requested() - rec.start.?.requested);
    try optNum(&j, "peak_rss_bytes", peakRssBytes());
    try j.close('}');
    try j.key("phases");
    try j.open('[');
    for (rec.phases.items) |p| {
        try j.openCompact('{');
        try j.field("kind", p.kind);
        try j.field("name", p.name);
        try j.field("wall_ns", p.wall_ns);
        try j.field("cpu_ns", p.cpu_ns);
        try j.field("alloc_bytes", p.alloc_bytes);
        try optNum(&j, "peak_rss_bytes", p.peak_rss_bytes);
        try j.close('}');
    }
    try j.close(']');
    try j.key("modules");
    try j.open('[');
    for (try moduleCosts(gpa, rec.phases.items)) |m| {
        try j.openCompact('{');
        try j.field("module", m.module);
        try j.field("rules", m.rules);
        try j.field("wall_ns", m.wall_ns);
        try j.field("cpu_ns", m.cpu_ns);
        try j.field("alloc_bytes", m.alloc_bytes);
        try j.close('}');
    }
    try j.close(']');
    try j.key("indexes");
    try j.open('[');
    for (index_uses) |u| {
        try j.openCompact('{');
        try j.field("index", u.name);
        try j.field("builds", @as(u64, u.builds));
        try j.field("consumers", @as(u64, u.consumers));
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

test "phases record allocated bytes and modules sum their rules" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var counter: Counter = .{ .child = arena.allocator() };
    const counted = counter.allocator();
    var rec: Recorder = .init(std.testing.io, arena.allocator());
    rec.counter = &counter;
    var mark = rec.begin();
    _ = try counted.alloc(u8, 1000);
    try rec.endModule(mark, "rule", "a", "text.x");
    mark = rec.begin();
    _ = try counted.alloc(u8, 24);
    try rec.endModule(mark, "rule", "b", "text.x");
    try std.testing.expectEqual(@as(u64, 1000), rec.phases.items[0].alloc_bytes);
    try std.testing.expectEqual(@as(u64, 24), rec.phases.items[1].alloc_bytes);
    const costs = try moduleCosts(arena.allocator(), rec.phases.items);
    try std.testing.expectEqual(@as(usize, 1), costs.len);
    try std.testing.expectEqual(@as(u64, 2), costs[0].rules);
    try std.testing.expectEqual(@as(u64, 1024), costs[0].alloc_bytes);
    if (peakRssBytes()) |rss| try std.testing.expect(rss > 0);
}
