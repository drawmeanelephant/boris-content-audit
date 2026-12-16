//! Core audit model for boris-content-audit (poetry mode).
//!
//! Identity and mapping are built exclusively from explicit current-Boris
//! graph evidence:
//!   1. a poetry record whose canonical `parent` is a source record,
//!   2. an explicit semantic relation (default kind `relates_to`) between a
//!      source record and a poetry record in either direction,
//!   3. a policy-supplied exact mapping table keyed by canonical IDs.
//!
//! Precedence and disagreement:
//!   - The policy exact mapping is evidence, not a silent override. All three
//!     evidence kinds are collected independently.
//!   - When all evidence names exactly one source record, the record is
//!     `mapped` and every evidence kind is recorded.
//!   - When evidence names two or more distinct source records via the same
//!     evidence kind, the record is `duplicate_mapping`.
//!   - When evidence names two or more distinct source records via different
//!     evidence kinds (parent vs relation vs policy), the record is
//!     `mapping_disagreement`.
//!   - When the only evidence names a duplicated canonical population rather
//!     than a single physical record, and that evidence does not itself
//!     disagree, the record is `ambiguous`: such claims stay visible for
//!     coverage but never validate ownership.
//!   - One poetry record is never silently assigned to multiple sources.
//!
//! Forbidden resolution (never used): filename matching, punctuation
//! stripping, case-insensitive path aliasing, title similarity, numeric
//! prefix guessing, and reverse relationships invented by the audit.

const std = @import("std");
const util = @import("util.zig");
const identity = @import("identity.zig");
const frontmatter = @import("frontmatter.zig");
const policy_mod = @import("policy.zig");
const verse = @import("verse.zig");
const inspect = @import("inspect.zig");

pub const RecordKind = enum {
    source,
    poetry,
    other,

    pub fn jsonName(self: RecordKind) []const u8 {
        return switch (self) {
            .source => "source",
            .poetry => "poetry",
            .other => "other",
        };
    }
};

pub const MalformedReason = enum {
    invalid_utf8,
    bom_rejected,
    oversized,
    unclosed_frontmatter,
    malformed_field,
    duplicate_key,
    invalid_path,
    invalid_status,

    pub fn jsonName(self: MalformedReason) []const u8 {
        return switch (self) {
            .invalid_utf8 => "invalid_utf8",
            .bom_rejected => "bom_rejected",
            .oversized => "oversized",
            .unclosed_frontmatter => "unclosed_frontmatter",
            .malformed_field => "malformed_field",
            .duplicate_key => "duplicate_key",
            .invalid_path => "invalid_path",
            .invalid_status => "invalid_status",
        };
    }
};

/// Alignment status of a poetry record (dead_reference is the source-side
/// analog and is counted separately).
pub const AlignmentStatus = enum {
    mapped,
    orphan,
    ambiguous,
    duplicate_mapping,
    mapping_disagreement,
    missing_target,
    malformed_record,

    pub fn jsonName(self: AlignmentStatus) []const u8 {
        return switch (self) {
            .mapped => "mapped",
            .orphan => "orphan",
            .ambiguous => "ambiguous",
            .duplicate_mapping => "duplicate_mapping",
            .mapping_disagreement => "mapping_disagreement",
            .missing_target => "missing_target",
            .malformed_record => "malformed_record",
        };
    }
};

pub const CoverageClass = enum {
    missing,
    present_empty,
    present_placeholder,
    present_substantive,
    ambiguous_mapping,
    malformed,

    pub fn jsonName(self: CoverageClass) []const u8 {
        return switch (self) {
            .missing => "missing",
            .present_empty => "present_empty",
            .present_placeholder => "present_placeholder",
            .present_substantive => "present_substantive",
            .ambiguous_mapping => "ambiguous_mapping",
            .malformed => "malformed",
        };
    }
};

pub const EvidenceKind = enum {
    parent,
    relation,
    policy,

    pub fn jsonName(self: EvidenceKind) []const u8 {
        return switch (self) {
            .parent => "parent",
            .relation => "relation",
            .policy => "policy",
        };
    }
};

pub const Claim = struct {
    owner_id: []const u8,
    /// Exact source-record index backing this claim. Canonical ids are not
    /// unique while a duplicate_id structural failure exists, so claim and
    /// coverage resolution must never use `owner_id` as a physical key.
    owner_index: usize,
    evidence: EvidenceKind,
    /// True when the canonical population named by the evidence is not a
    /// single physical record. Ambiguous claims may explain ambiguous
    /// coverage, but they never validate ownership by themselves.
    ambiguous: bool = false,
};

pub const Severity = enum {
    structural,
    finding,
    info,

    pub fn jsonName(self: Severity) []const u8 {
        return switch (self) {
            .structural => "structural",
            .finding => "finding",
            .info => "info",
        };
    }
};

pub const ExceptionParticipant = struct {
    /// Rule-specific participant role (for example owner, poetry, or target).
    role: []const u8,
    /// Canonical id when one exists; otherwise the stable id/path string the
    /// audit engine was already using as evidence.
    id: []const u8,
    /// Content-root-relative source path, present when the canonical id is
    /// duplicated and therefore cannot identify one record unambiguously.
    source_path: ?[]const u8 = null,
};

pub const Exception = struct {
    kind: []const u8,
    severity: Severity,
    record_id: []const u8,
    detail: []const u8,
    /// Exact-mapping target used to scope policy table diagnostics. Internal
    /// report-filtering provenance only; it is not serialized in schema v1/v2.
    scope_target: ?[]const u8 = null,
    /// Collection named by a collection-role policy diagnostic.
    scope_collection: ?[]const u8 = null,
    /// Structured schema-v2 provenance for the records or logical targets
    /// implicated in this diagnostic. Schema v1 omits this compatibility-only
    /// field; scoped filtering uses origin_path/record identity and the
    /// internal exact-mapping/collection scope fields instead.
    participants: []const ExceptionParticipant = &.{},
    /// Physical file that authored or caused a record-scoped diagnostic.
    /// Canonical-display diagnostics (notably duplicate_id) leave this null;
    /// record-authored diagnostics use it so duplicate/explicit id collisions
    /// cannot move the finding into an unrelated collection.
    origin_path: ?[]const u8 = null,
};

pub const Record = struct {
    id: ?[]const u8 = null,
    collection: []const u8,
    source_path: []const u8,
    title: ?[]const u8 = null,
    parent: ?[]const u8 = null,
    status: ?[]const u8 = null,
    tags: []const []const u8 = &.{},
    relations: []const frontmatter.Relation = &.{},
    unknown_keys: []const []const u8 = &.{},
    kind: RecordKind = .other,
    poetry_type: ?[]const u8 = null,
    malformed_reason: ?MalformedReason = null,
    verse: ?verse.Result = null,
    excluded: bool = false,
    /// Ownership claims (poetry records only).
    claims: []Claim = &.{},
    /// Resolved alignment status (poetry records).
    alignment: ?AlignmentStatus = null,
    /// Resolved owner (mapped poetry records).
    owner: ?[]const u8 = null,
    /// Coverage per expected poetry type (source records): parallel arrays.
    coverage_types: []const []const u8 = &.{},
    coverage_classes: []CoverageClass = &.{},
    /// Source record has at least one dead relation target.
    has_dead_reference: bool = false,
    /// Poetry record whose type has no registered verse shape: never analyzed
    /// as paragraph units, never granted substantive coverage.
    unsupported_shape: bool = false,
};

pub const TypeStats = struct {
    type_name: []const u8,
    records: usize = 0,
    verse_units: usize = 0,
    placeholder_units: usize = 0,
    substantive_units: usize = 0,
    malformed_units: usize = 0,
    in_band_records: usize = 0,
    out_of_band_records: usize = 0,
};

pub const DensityEntry = struct {
    unit_count: usize,
    record_count: usize,
};

pub const TypeDensity = struct {
    type_name: []const u8,
    distribution: []DensityEntry = &.{},
    in_band_records: usize = 0,
    out_of_band_records: usize = 0,
    lowest: [][]const u8 = &.{}, // record ids
    highest: [][]const u8 = &.{},
    lowest_count: usize = 0,
    highest_count: usize = 0,
};

pub const CoverageRow = struct {
    collection: []const u8,
    type_name: []const u8,
    expected: usize = 0,
    present_empty: usize = 0,
    present_placeholder: usize = 0,
    present_substantive: usize = 0,
    missing: usize = 0,
    ambiguous_mapping: usize = 0,
    malformed: usize = 0,

    pub fn structural(self: *const CoverageRow) usize {
        return self.present_empty + self.present_placeholder + self.present_substantive;
    }
    pub fn substantive(self: *const CoverageRow) usize {
        return self.present_substantive;
    }
    pub fn placeholderOnly(self: *const CoverageRow) usize {
        return self.present_placeholder;
    }
    pub fn missingCount(self: *const CoverageRow) usize {
        return self.missing;
    }
};

pub const CoverageState = struct {
    type_name: []const u8,
    state: CoverageClass,
};

pub const DeltaChange = struct {
    /// added_record | removed_record | coverage_changed | verse_changed |
    /// mapping_changed | placeholder_to_substantive | newly_orphaned |
    /// newly_resolved
    kind: []const u8,
    /// Canonical record id, or null for schema-v2 rows identifying an
    /// ID-less malformed record by source_path. Schema-v1 delta rows never
    /// use null because that legacy surface retains its id-only behavior.
    record_id: ?[]const u8,
    type_name: []const u8 = "",
    from: []const u8 = "",
    to: []const u8 = "",
    /// Structured form populated for coverage_changed rows. The legacy
    /// comma-encoded from/to strings remain for schema-v1 output only.
    coverage_from: ?[]const CoverageState = null,
    coverage_to: ?[]const CoverageState = null,
    source_path: ?[]const u8 = null,
};

pub const Audit = struct {
    records: []Record,
    /// canonical id -> record indexes (malformed records and records without id are not indexed)
    index: std.StringHashMapUnmanaged([]usize) = .{},
    /// content-root-relative source path -> record index
    path_index: std.StringHashMapUnmanaged(usize) = .{},
    policy: policy_mod.Policy,
    policy_digest: []const u8,
    source_root_label: []const u8,
    source_revision: ?[]const u8,
    page_family: identity.PageFamily = .markdown,
    exceptions: []Exception = &.{},
    exceptions_list: std.ArrayList(Exception) = .empty,
    exception_limit_reported: bool = false,
    /// sorted canonical ids (for report ordering)
    sorted_ids: [][]const u8 = &.{},
    /// coverage rows keyed by "collection\u{0}type"
    coverage_rows: []CoverageRow = &.{},
    type_stats: []TypeStats = &.{},
    type_densities: []TypeDensity = &.{},
    excluded_count: usize = 0,
    delta: ?[]DeltaChange = null,
    delta_v2: ?[]DeltaChange = null,
    previous_policy_digest: ?[]const u8 = null,
    previous_report_schema: ?u32 = null,
};

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

pub const DiscoveryError = error{
    ContentRootSymlink,
    OutputPathSymlink,
    ContentRootMissing,
    OutputInsideContentRoot,
    ContentRootInsideOutput,
    UnreadableContent,
    OutOfMemory,
};

pub const max_discovered_files: usize = 50_000;
pub const max_exceptions: usize = 10_000;

const walk_ctx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    out_rel: ?[]const u8, // root-relative output path ("" if not under root)
    page_family: identity.PageFamily,
};

/// A content-tree entry discovery refused to read because it is not a regular
/// file or directory (symlinks, FIFOs, sockets, devices, ...).
pub const SkippedEntry = struct {
    path: []const u8,
    kind: std.Io.File.Kind,
};

pub const Discovery = struct {
    pages: [][]const u8,
    skipped: []SkippedEntry,
};

fn entryKind(ctx: *const walk_ctx, dir: std.Io.Dir, entry: std.Io.Dir.Entry) !std.Io.File.Kind {
    if (entry.kind != .unknown) return entry.kind;
    // Directory iteration may report `.unknown` on filesystems that do not
    // expose types in readdir. Classify without following symlinks; in
    // particular never open a candidate page path merely to decide whether it
    // is a regular file (a FIFO open can block forever).
    const st = try dir.statFile(ctx.io, entry.name, .{ .follow_symlinks = false });
    return st.kind;
}

fn isReservedEntryName(rel: []const u8, name: []const u8) bool {
    if (util.isSkippedDirName(name)) return true;
    // Boris scanner contract: the content-root `includes/` tree is reserved
    // for include expansion, and every `*.assets` sibling tree belongs to
    // asset publishing. Neither contains pages.
    if (rel.len == 0 and util.eql(name, "includes")) return true;
    return std.mem.endsWith(u8, name, ".assets");
}

/// Iterative walk holding at most one directory descriptor beyond the content
/// root, so nesting depth is bounded by path length rather than the fd limit.
fn walkTree(ctx: *const walk_ctx, content_dir: std.Io.Dir, pages: *std.ArrayList([]const u8), skipped: *std.ArrayList(SkippedEntry)) !void {
    var pending: std.ArrayList([]const u8) = .empty;
    defer pending.deinit(ctx.gpa);
    try pending.append(ctx.gpa, "");
    while (pending.pop()) |rel| {
        // `.iterate = true` is required on Linux: without it, iterating the
        // child fails with EBADF (macOS tolerates the missing flag; the CI
        // lane caught this).
        const dir = if (rel.len == 0) content_dir else try util.openDirNoFollow(ctx.io, content_dir, rel, .{ .iterate = true });
        defer if (rel.len != 0) dir.close(ctx.io);
        var it = dir.iterate();
        while (try it.next(ctx.io)) |entry| {
            if (isReservedEntryName(rel, entry.name)) continue;
            const child_rel = if (rel.len == 0) try ctx.gpa.dupe(u8, entry.name) else try std.fmt.allocPrint(ctx.gpa, "{s}/{s}", .{ rel, entry.name });
            if (ctx.out_rel) |out_rel| {
                if (util.eql(out_rel, child_rel)) continue;
            }
            switch (try entryKind(ctx, dir, entry)) {
                .directory => try pending.append(ctx.gpa, child_rel),
                .file => if (identity.pageExtensionLen(entry.name, ctx.page_family) != null) try pages.append(ctx.gpa, child_rel),
                // The scanner contract admits regular files only. Symlinks
                // are never followed, and FIFOs, sockets, devices, and other
                // non-file kinds are never opened as pages.
                else => |kind| try skipped.append(ctx.gpa, .{ .path = child_rel, .kind = kind }),
            }
        }
    }
}

/// Discover files in the selected page family under the content root. Sorted,
/// symlinks and non-regular entries skipped (and returned for reporting),
/// generated/cache dirs skipped, and the explicit output dir skipped when it
/// would otherwise fall inside the walked tree (defense in depth; overlap is
/// refused earlier at the CLI layer).
pub fn discoverFiles(
    io: std.Io,
    gpa: std.mem.Allocator,
    root_dir: std.Io.Dir,
    content_root: []const u8,
    content_abs: []const u8,
    out_abs: ?[]const u8,
    page_family: identity.PageFamily,
) DiscoveryError!Discovery {
    if (util.hasSymlinkComponent(io, root_dir, content_root)) return error.ContentRootSymlink;
    // `.iterate = true` is required on Linux for the walk below to list the
    // content root (macOS tolerates the missing flag; the CI lane caught this).
    var content_dir = util.openDirNoFollow(io, root_dir, content_root, .{ .iterate = true }) catch return error.ContentRootMissing;
    defer content_dir.close(io);

    // Content-root-relative output path, when the output lives under content.
    var out_rel: ?[]const u8 = null;
    if (out_abs) |o| {
        if (std.mem.startsWith(u8, o, content_abs)) {
            var rest = o[content_abs.len..];
            while (rest.len > 0 and rest[0] == '/') rest = rest[1..];
            if (rest.len > 0) out_rel = rest;
        }
    }

    const ctx = walk_ctx{ .gpa = gpa, .io = io, .out_rel = out_rel, .page_family = page_family };
    var pages: std.ArrayList([]const u8) = .empty;
    errdefer pages.deinit(gpa);
    var skipped: std.ArrayList(SkippedEntry) = .empty;
    errdefer skipped.deinit(gpa);
    walkTree(&ctx, content_dir, &pages, &skipped) catch |err| {
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnreadableContent,
        }
    };
    util.sortStrings(gpa, pages.items);
    std.mem.sort(SkippedEntry, skipped.items, {}, struct {
        fn less(_: void, a: SkippedEntry, b: SkippedEntry) bool {
            return std.mem.order(u8, a.path, b.path) == .lt;
        }
    }.less);
    return .{ .pages = try pages.toOwnedSlice(gpa), .skipped = try skipped.toOwnedSlice(gpa) };
}

// ---------------------------------------------------------------------------
// Building the audit
// ---------------------------------------------------------------------------

pub const RunOptions = struct {
    root_dir: []const u8,
    content_root: []const u8,
    out_dir: []const u8,
    /// Lexical absolute path of the content root (for overlap/skip checks).
    content_root_abs: []const u8 = "",
    /// Lexical absolute path of the output dir.
    out_abs: ?[]const u8 = null,
    policy: ?policy_mod.Policy = null,
    policy_digest: []const u8 = "",
    previous_report_bytes: ?[]const u8 = null,
    source_revision: ?[]const u8 = null,
    page_family: identity.PageFamily = .markdown,
    quiet: bool = false,
};

pub const PageBytes = struct {
    bytes: []u8,
    oversized: bool,

    const Classification = struct {
        id: ?[]const u8 = null,
        malformed: ?MalformedReason = null,
        parsed: ?frontmatter.Parsed = null,
    };

    /// A bad path outranks size and parse errors, but does not hide
    /// accepted metadata (including an explicit id) from either audit.
    pub fn classify(self: PageBytes, gpa: std.mem.Allocator, path: []const u8, family: identity.PageFamily) !Classification {
        var result: Classification = .{};
        const derived = identity.canonicalEntityId(gpa, path, family) catch |err| blk: {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            result.malformed = .invalid_path;
            break :blk null;
        };
        if (self.oversized and result.malformed == null) result.malformed = .oversized;
        switch (try frontmatter.parse(gpa, self.bytes)) {
            .ok => |p| {
                result.id = p.id orelse derived;
                result.parsed = p;
            },
            .err => |issue| {
                if (result.malformed == null) result.malformed = malformedReasonOf(issue);
            },
        }
        return result;
    }
};

test "bad paths retain accepted explicit ids but outrank frontmatter rejections" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const path = "Bad Dir/page.md";
    const bytes = try gpa.dupe(u8, "---\r\nid: haikus/HAI-0042\r\n---\r\nverse");
    const page: PageBytes = .{ .bytes = bytes, .oversized = false };
    const accepted = try page.classify(gpa, path, .markdown);
    try std.testing.expectEqual(MalformedReason.invalid_path, accepted.malformed.?);
    try std.testing.expectEqualStrings("haikus/HAI-0042", accepted.id.?);
    try std.testing.expectEqual(4, inspect.lineNumberAt(bytes, accepted.parsed.?.body_offset));

    const broken: PageBytes = .{ .bytes = bytes[0..5], .oversized = false };
    const rejected = try broken.classify(gpa, path, .markdown);
    try std.testing.expectEqual(MalformedReason.invalid_path, rejected.malformed.?);
    try std.testing.expect(rejected.parsed == null and rejected.id == null);
}

/// Read a source file with a bounded `max_source_bytes + 1` allocation: an
/// arbitrarily large file is never loaded into memory before it is classified
/// as oversized. Mirrors the product reader (src/source_io.zig).
fn readFileBounded(
    io: std.Io,
    dir: std.Io.Dir,
    name: []const u8,
    allocator: std.mem.Allocator,
) !PageBytes {
    var file = try dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    const stat = try file.stat(io);
    const size = std.math.cast(usize, stat.size) orelse return error.SourceTooLarge;
    var reader = file.reader(io, &.{});
    if (size <= frontmatter.max_source_bytes) {
        const bytes = try reader.interface.readAlloc(allocator, size);
        return .{ .bytes = bytes, .oversized = false };
    }
    const prefix = try allocator.alloc(u8, frontmatter.max_source_bytes + 1);
    errdefer allocator.free(prefix);
    try reader.interface.readSliceAll(prefix);
    return .{ .bytes = prefix, .oversized = true };
}

/// Reads discovered pages beneath the content root. Each page directory is
/// opened component by component without following symlinks, so a directory
/// swapped for a symlink after discovery cannot redirect a read; the sorted
/// page order lets one directory descriptor serve all of its pages.
pub const PageReader = struct {
    root: std.Io.Dir,
    content_root: []const u8,
    parent: ?std.Io.Dir = null,
    parent_rel: []const u8 = "",

    pub fn read(self: *PageReader, io: std.Io, gpa: std.mem.Allocator, rel: []const u8) !PageBytes {
        const dir_rel = std.fs.path.dirname(rel) orelse "";
        if (self.parent == null or !util.eql(self.parent_rel, dir_rel)) {
            self.close(io);
            const dir_path = if (dir_rel.len == 0) self.content_root else try std.fmt.allocPrint(gpa, "{s}/{s}", .{ self.content_root, dir_rel });
            self.parent = try util.openDirNoFollow(io, self.root, dir_path, .{});
            self.parent_rel = dir_rel;
        }
        return readFileBounded(io, self.parent.?, std.fs.path.basename(rel), gpa);
    }

    pub fn close(self: *PageReader, io: std.Io) void {
        if (self.parent) |dir| dir.close(io);
        self.parent = null;
    }
};

pub fn collectionOfPath(rel: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, rel, '/')) |slash| return rel[0..slash];
    return "";
}

fn sortedPair(a: []const u8, b: []const u8) struct { a: []const u8, b: []const u8 } {
    if (std.mem.order(u8, a, b) == .lt) return .{ .a = a, .b = b };
    return .{ .a = b, .b = a };
}

fn buildIndex(gpa: std.mem.Allocator, records: []Record) !std.StringHashMapUnmanaged([]usize) {
    var lists: std.StringHashMapUnmanaged(std.ArrayList(usize)) = .{};
    defer lists.deinit(gpa);
    for (records, 0..) |rec, i| {
        if (rec.malformed_reason != null) continue;
        const id = rec.id orelse continue;
        const entry = try lists.getOrPut(gpa, id);
        if (!entry.found_existing) entry.value_ptr.* = .empty;
        try entry.value_ptr.append(gpa, i);
    }

    var index: std.StringHashMapUnmanaged([]usize) = .{};
    errdefer index.deinit(gpa);
    var it = lists.iterator();
    while (it.next()) |entry| {
        try index.put(gpa, entry.key_ptr.*, try entry.value_ptr.toOwnedSlice(gpa));
    }
    return index;
}

/// Build the full audit. Runs entirely in an arena-backed `gpa`.
pub fn run(
    io: std.Io,
    gpa: std.mem.Allocator,
    root_dir_handle: std.Io.Dir,
    options: RunOptions,
) !Audit {
    var audit: Audit = .{
        .records = &.{},
        .policy = options.policy orelse policy_mod.Policy{},
        .policy_digest = options.policy_digest,
        .source_root_label = options.content_root,
        .source_revision = options.source_revision,
        .page_family = options.page_family,
    };
    // When no policy was supplied, digest of the empty policy.
    if (audit.policy_digest.len == 0) {
        audit.policy_digest = try util.sha256Hex(gpa, "{}");
    }

    // Collection overlap sanity: a collection cannot be both source and poetry.
    var pc_it = audit.policy.poetry_collections.iterator();
    while (pc_it.next()) |pc| {
        if (audit.policy.eligible_collections.contains(pc.key_ptr.*)) {
            try addException(&audit, gpa, .{
                .kind = "collection_role_overlap",
                .severity = .structural,
                .record_id = pc.key_ptr.*,
                .scope_collection = pc.key_ptr.*,
                .detail = "collection is listed in both eligible_collections and poetry_collections",
            });
        }
    }

    const discovery = try discoverFiles(io, gpa, root_dir_handle, options.content_root, options.content_root_abs, options.out_abs, options.page_family);
    for (discovery.skipped) |entry| {
        try addException(&audit, gpa, .{
            .kind = "skipped_entry",
            .severity = .info,
            .record_id = entry.path,
            .origin_path = entry.path,
            .detail = if (entry.kind == .sym_link)
                "symlink skipped; discovery never follows symlinks"
            else
                try std.fmt.allocPrint(gpa, "non-regular file ({s}) skipped; discovery reads regular files only", .{@tagName(entry.kind)}),
        });
    }
    var files = discovery.pages;
    if (files.len > max_discovered_files) {
        try addException(&audit, gpa, .{
            .kind = "limit_exceeded",
            .severity = .structural,
            .record_id = "discovery",
            .detail = "discovered file count limit exceeded; only the deterministic prefix was audited",
        });
        files = files[0..max_discovered_files];
    }
    var records: std.ArrayList(Record) = .empty;
    errdefer records.deinit(gpa);

    var pages: PageReader = .{ .root = root_dir_handle, .content_root = options.content_root };
    defer pages.close(io);
    for (files) |rel| {
        const read = pages.read(io, gpa, rel) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            try addException(&audit, gpa, .{
                .kind = "unreadable_file",
                .severity = .structural,
                .record_id = rel,
                .origin_path = rel,
                .detail = "could not read file",
            });
            continue;
        };
        try appendRecord(gpa, &audit, &records, rel, read, options.page_family);
    }

    audit.records = try records.toOwnedSlice(gpa);
    try finalize(&audit, gpa);
    return audit;
}

fn appendRecord(
    gpa: std.mem.Allocator,
    audit: *Audit,
    records: *std.ArrayList(Record),
    rel: []const u8,
    read: PageBytes,
    page_family: identity.PageFamily,
) !void {
    const page = try read.classify(gpa, rel, page_family);
    const collection = collectionOfPath(rel);
    var rec: Record = .{
        .collection = collection,
        .source_path = rel,
        .id = page.id,
        .malformed_reason = page.malformed,
    };

    if (page.parsed) |p| {
        rec.title = p.title;
        rec.parent = p.parent;
        rec.status = p.status;
        rec.tags = p.tags;
        rec.relations = p.relations;
        rec.unknown_keys = p.unknown_keys;
        // Verse analysis for poetry-collection records.
        if (audit.policy.poetryTypeOfCollection(collection)) |ptype| {
            rec.kind = .poetry;
            rec.poetry_type = ptype;
            if (rec.malformed_reason == null) {
                if (!verse.isRegisteredShape(ptype)) {
                    // Unsupported shape policy (docs/poetry-shapes.md): an
                    // unregistered type is never analyzed as paragraph
                    // units, never grants substantive coverage, and is
                    // classified as an unsupported/malformed shape.
                    rec.unsupported_shape = true;
                    rec.verse = null;
                    try addException(audit, gpa, .{
                        .kind = "unregistered_poetry_shape",
                        .severity = .structural,
                        .record_id = rel,
                        .origin_path = rel,
                        .detail = try std.fmt.allocPrint(gpa, "poetry type '{s}' has no registered shape; its verse is not analyzed and it is classified as an unsupported shape", .{ptype}),
                    });
                } else {
                    const shape = verse.shapeForType(ptype);
                    rec.verse = try verse.analyzeAt(gpa, read.bytes[p.body_offset..], shape, audit.policy.placeholder, p.title, inspect.lineNumberAt(read.bytes, p.body_offset));
                }
            }
        } else if (audit.policy.isEligibleSourceCollection(collection)) {
            rec.kind = .source;
        }
        // Legacy fields are reportable but never canonical.
        for (p.unknown_keys) |k| {
            try addException(audit, gpa, .{
                .kind = "legacy_field",
                .severity = .info,
                .record_id = rel,
                .origin_path = rel,
                .detail = try std.fmt.allocPrint(gpa, "unknown/legacy frontmatter key '{s}' reported, not used as truth", .{k}),
            });
        }
    }

    try records.append(gpa, rec);
}

/// The record-level classification of a frontmatter rejection. Shared with
/// the generic source catalog so both audits classify sources identically.
pub fn malformedReasonOf(issue: frontmatter.ParseIssue) MalformedReason {
    return switch (issue) {
        .invalid_utf8 => .invalid_utf8,
        .bom_rejected => .bom_rejected,
        .oversized => .oversized,
        .frontmatter_too_large => .oversized,
        .unclosed_frontmatter => .unclosed_frontmatter,
        .malformed_field => .malformed_field,
        .duplicate_key => .duplicate_key,
        .invalid_status => .invalid_status,
        .too_many_fields, .too_many_tags, .tag_too_long, .summary_too_long, .invalid_entity_id, .unsupported_form => .malformed_field,
    };
}

fn dupeParticipants(gpa: std.mem.Allocator, entries: []const ExceptionParticipant) ![]const ExceptionParticipant {
    return try gpa.dupe(ExceptionParticipant, entries);
}

fn addException(audit: *Audit, gpa: std.mem.Allocator, e: Exception) !void {
    if (audit.exceptions_list.items.len >= max_exceptions - 1) {
        if (!audit.exception_limit_reported) {
            audit.exception_limit_reported = true;
            try audit.exceptions_list.append(gpa, .{
                .kind = "limit_exceeded",
                .severity = .structural,
                .record_id = "audit",
                .detail = "exception limit exceeded; later exceptions were suppressed deterministically",
            });
        }
        return;
    }
    try audit.exceptions_list.append(gpa, e);
}

fn recordLess(_: void, a: Record, b: Record) bool {
    const ai = a.id orelse "";
    const bi = b.id orelse "";
    const o = std.mem.order(u8, ai, bi);
    if (o != .eq) return o == .lt;
    return std.mem.order(u8, a.source_path, b.source_path) == .lt;
}

fn finalize(audit: *Audit, gpa: std.mem.Allocator) !void {
    // Sort records by canonical id (records without a valid identity sort first deterministically).
    std.mem.sort(Record, audit.records, {}, recordLess);

    audit.index = try buildIndex(gpa, audit.records);
    errdefer audit.index.deinit(gpa);
    try audit.path_index.ensureTotalCapacity(gpa, std.math.cast(u32, audit.records.len) orelse return error.OutOfMemory);
    for (audit.records, 0..) |rec, i| audit.path_index.putAssumeCapacity(rec.source_path, i);

    // Duplicate canonical ids are structural failures. The diagnostic belongs
    // to the complete physical participant set, not just the first index hit:
    // filtered reports use those participants for scope, and the detail names
    // every path so no side of the collision is hidden.
    var dup_it = audit.index.iterator();
    while (dup_it.next()) |entry| {
        const hits = entry.value_ptr.*;
        if (hits.len < 2) continue;
        var paths: std.ArrayList(u8) = .empty;
        var participants: std.ArrayList(ExceptionParticipant) = .empty;
        var indexes: std.ArrayList(usize) = .empty;
        try indexes.appendSlice(gpa, hits);
        sortRecordIndexesByPath(audit.records, indexes.items);
        for (indexes.items, 0..) |hit, hi| {
            if (hi > 0) try paths.appendSlice(gpa, ", ");
            try paths.print(gpa, "'{s}'", .{audit.records[hit].source_path});
            try participants.append(gpa, .{ .role = "path", .id = audit.records[hit].source_path });
        }
        try addException(audit, gpa, .{
            .kind = "duplicate_id",
            .severity = .structural,
            .record_id = entry.key_ptr.*,
            .detail = try std.fmt.allocPrint(gpa, "canonical id '{s}' appears more than once (paths: {s})", .{ entry.key_ptr.*, try paths.toOwnedSlice(gpa) }),
            .participants = try participants.toOwnedSlice(gpa),
        });
    }

    // Malformed records are structural failures (malformed frontmatter,
    // invalid UTF-8, invalid identity paths, oversized files).
    for (audit.records) |*rec| {
        if (rec.malformed_reason) |reason| {
            try addException(audit, gpa, .{
                .kind = "malformed_record",
                .severity = .structural,
                .record_id = rec.source_path,
                .origin_path = rec.source_path,
                .detail = try std.fmt.allocPrint(gpa, "malformed record: {s}", .{reason.jsonName()}),
                .participants = try dupeParticipants(gpa, &.{.{ .role = "record", .id = rec.id orelse rec.source_path, .source_path = rec.source_path }}),
            });
        }
    }

    // Per-record exclusions.
    for (audit.records) |*rec| {
        if (rec.id) |id| {
            if (audit.policy.isExcludedId(id)) rec.excluded = true;
        }
        if (rec.status) |st| {
            if (audit.policy.isExcludedStatus(st)) rec.excluded = true;
        }
        if (rec.excluded) audit.excluded_count += 1;
    }

    // Resolve alignment + coverage.
    try resolveMappings(audit, gpa);
    try computeCoverage(audit, gpa);
    try computeTypeStats(audit, gpa);
    try computeDensity(audit, gpa);
    try sortExceptions(audit, gpa);
    audit.exceptions = audit.exceptions_list.items;

    // Sorted canonical ids.
    var ids: std.ArrayList([]const u8) = .empty;
    for (audit.records) |rec| {
        if (rec.malformed_reason != null) continue;
        if (rec.id) |id| try ids.append(gpa, id);
    }
    util.sortStrings(gpa, ids.items);
    audit.sorted_ids = try ids.toOwnedSlice(gpa);
}

fn sortExceptions(audit: *Audit, gpa: std.mem.Allocator) !void {
    _ = gpa;
    std.mem.sort(Exception, audit.exceptions_list.items, {}, struct {
        fn less(_: void, a: Exception, b: Exception) bool {
            const ka = a.kind;
            const kb = b.kind;
            const ko = std.mem.order(u8, ka, kb);
            if (ko != .eq) return ko == .lt;
            const ro = std.mem.order(u8, a.record_id, b.record_id);
            if (ro != .eq) return ro == .lt;
            return std.mem.order(u8, a.detail, b.detail) == .lt;
        }
    }.less);
}

// ---------------------------------------------------------------------------
// Mapping resolution
// ---------------------------------------------------------------------------

/// Validate the complete policy mapping table, key side and owner side:
///   - the poetry-id key must exist and be a poetry record (else stale key),
///   - the owner must exist (else missing target),
///   - the owner must be a source record (else impossible mapping),
///   - the owner must be in an eligible source collection.
/// Every violation is a structural finding, never a silent orphan.
fn validatePolicyMappingTable(audit: *Audit, gpa: std.mem.Allocator) !void {
    var it = audit.policy.exact_mappings.iterator();
    while (it.next()) |e| {
        const poetry_key = e.key_ptr.*;
        const owner = e.value_ptr.*;
        const key_hits = audit.index.get(poetry_key);
        if (key_hits == null) {
            try addException(audit, gpa, .{
                .kind = "stale_exact_mapping_key",
                .severity = .structural,
                .record_id = poetry_key,
                .detail = "policy exact_mappings key names a poetry id that does not exist in the canonical index",
                .scope_target = owner,
                .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "owner", owner),
            });
        } else if (key_hits.?.len != 1) {
            try addException(audit, gpa, .{
                .kind = "ambiguous_mapping",
                .severity = .structural,
                .record_id = poetry_key,
                .detail = "policy exact_mappings key resolves to multiple canonical records and does not identify one poetry record",
                .scope_target = owner,
                .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "owner", owner),
            });
        } else if (audit.records[key_hits.?[0]].kind != .poetry) {
            try addException(audit, gpa, .{
                .kind = "mapping_key_not_poetry",
                .severity = .structural,
                .record_id = poetry_key,
                .detail = "policy exact_mappings key does not resolve to a poetry record",
                .scope_target = owner,
                .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "owner", owner),
            });
        }

        const owner_hits = audit.index.get(owner);
        if (owner_hits == null) {
            try addException(audit, gpa, .{
                .kind = "missing_policy_target",
                .severity = .structural,
                .record_id = poetry_key,
                .detail = try std.fmt.allocPrint(gpa, "policy exact_mappings target '{s}' does not exist in the canonical index", .{owner}),
                .scope_target = owner,
                .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "target", owner),
            });
        } else if (owner_hits.?.len != 1) {
            try addException(audit, gpa, .{
                .kind = "ambiguous_mapping",
                .severity = .structural,
                .record_id = poetry_key,
                .detail = try std.fmt.allocPrint(gpa, "policy exact_mappings target '{s}' resolves to multiple canonical records and does not identify one source record", .{owner}),
                .scope_target = owner,
                .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "target", owner),
            });
        } else {
            const owner_index = owner_hits.?[0];
            if (audit.records[owner_index].kind != .source) {
                try addException(audit, gpa, .{
                    .kind = "mapping_target_not_source",
                    .severity = .structural,
                    .record_id = poetry_key,
                    .detail = try std.fmt.allocPrint(gpa, "policy exact_mappings target '{s}' exists but is not a source record", .{owner}),
                    .scope_target = owner,
                    .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "target", owner),
                });
            } else if (!audit.policy.isEligibleSourceCollection(audit.records[owner_index].collection)) {
                try addException(audit, gpa, .{
                    .kind = "mapping_target_ineligible",
                    .severity = .structural,
                    .record_id = poetry_key,
                    .detail = try std.fmt.allocPrint(gpa, "policy exact_mappings target '{s}' is a source record but its collection is not an eligible source collection", .{owner}),
                    .scope_target = owner,
                    .participants = try participantsForIdPair(audit, gpa, "poetry", poetry_key, "target", owner),
                });
            }
        }
    }
}

fn appendSourceClaims(
    audit: *const Audit,
    gpa: std.mem.Allocator,
    claims: *std.ArrayList(Claim),
    hits: []const usize,
    evidence: EvidenceKind,
    ambiguous: bool,
) !usize {
    var source_hits: usize = 0;
    for (hits) |i| {
        if (audit.records[i].kind == .source) {
            source_hits += 1;
            try claims.append(gpa, .{ .owner_id = audit.records[i].id.?, .owner_index = i, .evidence = evidence, .ambiguous = ambiguous });
        }
    }
    return source_hits;
}

fn resolveMappings(audit: *Audit, gpa: std.mem.Allocator) !void {
    // 0. Validate the complete policy mapping table.
    try validatePolicyMappingTable(audit, gpa);

    // 1. Reverse relation map: target id -> source record indexes claiming it.
    //    Built from eligible source records' relations only (mapping kinds).
    var rel_claims: std.StringHashMapUnmanaged([]usize) = .{};
    defer rel_claims.deinit(gpa);
    for (audit.records, 0..) |*rec, i| {
        if (rec.kind != .source) continue;
        if (rec.excluded) continue;
        if (rec.malformed_reason != null) continue;
        for (rec.relations) |rel| {
            if (!audit.policy.relationKindCounts(rel.kind)) continue;
            const list = rel_claims.get(rel.target) orelse &.{};
            const new_list = try gpa.alloc(usize, list.len + 1);
            @memcpy(new_list[0..list.len], list);
            new_list[list.len] = i;
            try rel_claims.put(gpa, rel.target, new_list);
            const target_hits = audit.index.get(rel.target);
            if (target_hits == null) {
                rec.has_dead_reference = true;
                try addException(audit, gpa, .{
                    .kind = "dead_reference",
                    .severity = .structural,
                    .record_id = rec.id orelse rec.source_path,
                    .origin_path = rec.source_path,
                    .detail = try std.fmt.allocPrint(gpa, "relation '{s}={s}' targets a record not present in the canonical index", .{ rel.kind, rel.target }),
                    .participants = try participantsForRecordAndId(audit, gpa, "source", rec, "target", rel.target),
                });
            } else if (target_hits.?.len != 1) {
                var includes_poetry = false;
                for (target_hits.?) |hit| {
                    if (audit.records[hit].kind == .poetry) {
                        includes_poetry = true;
                        break;
                    }
                }
                if (includes_poetry) {
                    try addException(audit, gpa, .{
                        .kind = "ambiguous_mapping",
                        .severity = .structural,
                        .record_id = rel.target,
                        .origin_path = rec.source_path,
                        .detail = try std.fmt.allocPrint(gpa, "relation '{s}={s}' resolves to multiple canonical records and is not ownership evidence", .{ rel.kind, rel.target }),
                        .participants = try participantsForRecordAndId(audit, gpa, "source", rec, "target", rel.target),
                    });
                }
            }
        }
    }

    // 2. For each poetry record: collect ALL evidence independently. A dead
    //    or impossible evidence target records a structural exception but must
    //    not erase valid parent/relation/policy evidence. Evidence naming a
    //    duplicated canonical population is retained as an ambiguous claim so
    //    coverage can show the contest, but it never validates ownership.
    for (audit.records) |*rec| {
        if (rec.kind != .poetry) continue;
        if (rec.excluded) continue;
        if (rec.malformed_reason != null) {
            rec.alignment = .malformed_record;
            continue;
        }
        // Unsupported-shape records still collect claims so coverage can
        // attribute the record to its source as malformed; their verse is
        // never counted and their alignment stays malformed_record.
        const unsupported = rec.unsupported_shape;
        const id = rec.id.?;

        var claims: std.ArrayList(Claim) = .empty;
        errdefer claims.deinit(gpa);
        var dead_evidence = false;
        var ambiguous_evidence = false;

        // Evidence 1: parent edge to a source record. A parent naming the
        // record's own poetry collection is a collection grouping (e.g.
        // `parent: haikus`), not a graph edge to a source.
        if (rec.parent) |parent_id| {
            if (!util.eql(parent_id, rec.collection)) {
                const hits = audit.index.get(parent_id);
                if (hits == null) {
                    dead_evidence = true;
                    try addException(audit, gpa, .{
                        .kind = "missing_target",
                        .severity = .structural,
                        .record_id = id,
                        .origin_path = rec.source_path,
                        .detail = try std.fmt.allocPrint(gpa, "parent '{s}' does not exist in the canonical index", .{parent_id}),
                        .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", parent_id),
                    });
                } else {
                    const population_ambiguous = hits.?.len != 1;
                    if (population_ambiguous) {
                        ambiguous_evidence = true;
                        try addException(audit, gpa, .{
                            .kind = "ambiguous_mapping",
                            .severity = .structural,
                            .record_id = id,
                            .origin_path = rec.source_path,
                            .detail = try std.fmt.allocPrint(gpa, "parent '{s}' resolves to multiple canonical records and is not ownership evidence", .{parent_id}),
                            .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", parent_id),
                        });
                    }
                    const source_hits = try appendSourceClaims(audit, gpa, &claims, hits.?, .parent, population_ambiguous);
                    if (!population_ambiguous and source_hits == 0) {
                        // Existing unique target that is not a source record: an
                        // impossible mapping, structural, never a silent orphan.
                        dead_evidence = true;
                        try addException(audit, gpa, .{
                            .kind = "mapping_target_not_source",
                            .severity = .structural,
                            .record_id = id,
                            .origin_path = rec.source_path,
                            .detail = try std.fmt.allocPrint(gpa, "parent '{s}' exists but is not a source record", .{parent_id}),
                            .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", parent_id),
                        });
                    }
                }
            }
        }

        // Evidence 2a: relations from this poetry record.
        for (rec.relations) |rel| {
            if (!audit.policy.relationKindCounts(rel.kind)) continue;
            const hits = audit.index.get(rel.target);
            if (hits == null) {
                dead_evidence = true;
                try addException(audit, gpa, .{
                    .kind = "missing_target",
                    .severity = .structural,
                    .record_id = id,
                    .origin_path = rec.source_path,
                    .detail = try std.fmt.allocPrint(gpa, "relation '{s}={s}' targets a record not present in the canonical index", .{ rel.kind, rel.target }),
                    .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", rel.target),
                });
                continue;
            }
            const population_ambiguous = hits.?.len != 1;
            if (population_ambiguous) {
                ambiguous_evidence = true;
                try addException(audit, gpa, .{
                    .kind = "ambiguous_mapping",
                    .severity = .structural,
                    .record_id = id,
                    .origin_path = rec.source_path,
                    .detail = try std.fmt.allocPrint(gpa, "relation '{s}={s}' resolves to multiple canonical records and is not ownership evidence", .{ rel.kind, rel.target }),
                    .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", rel.target),
                });
            }
            const source_hits = try appendSourceClaims(audit, gpa, &claims, hits.?, .relation, population_ambiguous);
            if (!population_ambiguous and source_hits == 0) {
                dead_evidence = true;
                try addException(audit, gpa, .{
                    .kind = "mapping_target_not_source",
                    .severity = .structural,
                    .record_id = id,
                    .origin_path = rec.source_path,
                    .detail = try std.fmt.allocPrint(gpa, "relation '{s}={s}' target exists but is not a source record", .{ rel.kind, rel.target }),
                    .participants = try participantsForRecordAndId(audit, gpa, "poetry", rec, "target", rel.target),
                });
            }
        }

        // Evidence 2b: source records referencing this poetry record. This
        // evidence is keyed by the poem's canonical id, so a duplicated poem
        // id makes it ambiguous even when exactly one source claims that id.
        const self_ambiguous = if (audit.index.get(id)) |hits| hits.len != 1 else false;
        if (rel_claims.get(id)) |claimers| {
            if (self_ambiguous) ambiguous_evidence = true;
            for (claimers) |i| {
                try claims.append(gpa, .{ .owner_id = audit.records[i].id.?, .owner_index = i, .evidence = .relation, .ambiguous = self_ambiguous });
            }
        }

        // Evidence 3: policy exact mapping for this poetry id. Violations of
        // the policy table (stale key, missing target, non-source target, or
        // an ambiguous canonical population) are reported once by
        // validatePolicyMappingTable; here we only consume the mapping for
        // claims. Ambiguity in either the key population or owner population
        // makes this evidence non-validating.
        if (audit.policy.exactMappingOwner(id)) |owner| {
            var evidence_ambiguous = self_ambiguous;
            if (self_ambiguous) ambiguous_evidence = true;
            const hits = audit.index.get(owner);
            if (hits == null) {
                dead_evidence = true;
            } else {
                const owner_ambiguous = hits.?.len != 1;
                evidence_ambiguous = evidence_ambiguous or owner_ambiguous;
                if (owner_ambiguous) ambiguous_evidence = true;
                const source_hits = try appendSourceClaims(audit, gpa, &claims, hits.?, .policy, evidence_ambiguous);
                if (!owner_ambiguous and source_hits == 0) dead_evidence = true;
            }
        }

        if (unsupported) {
            rec.alignment = .malformed_record;
            rec.claims = try gpa.dupe(Claim, claims.items);
            continue;
        }

        // Resolution: unambiguous evidence decides ownership. Ambiguous
        // claims remain visible for coverage and contested classification but
        // cannot produce `mapped` by themselves.
        var valid_claims: std.ArrayList(Claim) = .empty;
        defer valid_claims.deinit(gpa);
        for (claims.items) |claim| {
            if (!claim.ambiguous) try valid_claims.append(gpa, claim);
        }
        if (valid_claims.items.len > 0) {
            try resolveOwner(audit, gpa, rec, claims.items, valid_claims.items, true);
        } else if (claims.items.len > 0) {
            try resolveOwner(audit, gpa, rec, claims.items, claims.items, false);
        } else if (ambiguous_evidence) {
            rec.alignment = .ambiguous;
            rec.claims = try gpa.dupe(Claim, claims.items);
        } else {
            rec.alignment = if (dead_evidence) .missing_target else .orphan;
        }
    }
}

fn evidenceKindIndex(kind: EvidenceKind) usize {
    return switch (kind) {
        .parent => 0,
        .relation => 1,
        .policy => 2,
    };
}

fn ownerListContains(list: []const usize, owner_index: usize) bool {
    for (list) |item| {
        if (item == owner_index) return true;
    }
    return false;
}

fn evidenceKindsAgreeOnOwners(gpa: std.mem.Allocator, claims: []const Claim) !bool {
    var sets: [3]std.ArrayList(usize) = undefined;
    for (&sets) |*set| set.* = .empty;
    defer {
        for (&sets) |*set| set.deinit(gpa);
    }
    var seen: [3]bool = .{ false, false, false };
    for (claims) |claim| {
        const ki = evidenceKindIndex(claim.evidence);
        seen[ki] = true;
        if (!ownerListContains(sets[ki].items, claim.owner_index)) try sets[ki].append(gpa, claim.owner_index);
    }

    var kind_count: usize = 0;
    var first_index: ?usize = null;
    var agree = true;
    for (0..3) |i| {
        if (!seen[i]) continue;
        kind_count += 1;
        if (first_index) |fi| {
            const a = sets[fi].items;
            const b = sets[i].items;
            if (a.len != b.len) {
                agree = false;
                continue;
            }
            for (a) |owner_index| {
                if (!ownerListContains(b, owner_index)) {
                    agree = false;
                    break;
                }
            }
        } else {
            first_index = i;
        }
    }
    return kind_count >= 2 and agree;
}

fn resolveOwner(
    audit: *Audit,
    gpa: std.mem.Allocator,
    rec: *Record,
    all_claims: []const Claim,
    resolution_claims: []const Claim,
    allow_mapped: bool,
) !void {
    // Distinct physical owners, and the set of evidence kinds per owner.
    // Canonical id strings cannot deduplicate owners: duplicate_id collisions
    // intentionally keep several distinct records under one string.
    var owners: std.ArrayList(usize) = .empty;
    defer owners.deinit(gpa);
    var owner_kinds: std.ArrayList(EvidenceKind) = .empty;
    defer owner_kinds.deinit(gpa);
    for (resolution_claims) |c| {
        var found = false;
        for (owners.items) |owner_index| {
            if (owner_index == c.owner_index) {
                try owner_kinds.append(gpa, c.evidence);
                found = true;
                break;
            }
        }
        if (!found) {
            try owners.append(gpa, c.owner_index);
            try owner_kinds.append(gpa, c.evidence);
        }
    }

    if (owners.items.len == 1) {
        rec.claims = try gpa.dupe(Claim, all_claims);
        if (!allow_mapped) {
            rec.alignment = .ambiguous;
            return;
        }
        rec.alignment = .mapped;
        rec.owner = audit.records[owners.items[0]].id.?;
        return;
    }

    if (!allow_mapped and try evidenceKindsAgreeOnOwners(gpa, resolution_claims)) {
        rec.alignment = .ambiguous;
        rec.claims = try gpa.dupe(Claim, all_claims);
        return;
    }

    // Contested: the machine-readable flavor is set on the record itself
    // (duplicate_mapping when the same evidence kind names several owners,
    // mapping_disagreement when different evidence kinds disagree), so the
    // alignment counts and the per-record output always agree.
    var distinct_kinds: usize = 0;
    var kinds_seen: [3]bool = .{ false, false, false };
    for (owner_kinds.items) |k| {
        const ki: usize = switch (k) {
            .parent => 0,
            .relation => 1,
            .policy => 2,
        };
        if (!kinds_seen[ki]) {
            kinds_seen[ki] = true;
            distinct_kinds += 1;
        }
    }
    const flavor: AlignmentStatus = if (distinct_kinds == 1) .duplicate_mapping else .mapping_disagreement;
    rec.alignment = flavor;
    rec.claims = try gpa.dupe(Claim, all_claims);
    var detail: std.ArrayList(u8) = .empty;
    for (owners.items, 0..) |owner_index, oi| {
        if (oi > 0) try detail.appendSlice(gpa, ", ");
        const owner_rec = audit.records[owner_index];
        try detail.print(gpa, "{s} ({s})", .{ owner_rec.id.?, owner_rec.source_path });
    }
    var participants: std.ArrayList(ExceptionParticipant) = .empty;
    try participants.append(gpa, participantForRecord(audit, "poetry", rec));
    for (owners.items) |owner_index| try participants.append(gpa, participantForRecord(audit, "owner", &audit.records[owner_index]));
    try addException(audit, gpa, .{
        .kind = flavor.jsonName(),
        .severity = .structural,
        .record_id = rec.id.?,
        .origin_path = rec.source_path,
        .detail = try std.fmt.allocPrint(gpa, "poetry record is claimed by multiple source records: {s}", .{try detail.toOwnedSlice(gpa)}),
        .participants = try participants.toOwnedSlice(gpa),
    });
}

// ---------------------------------------------------------------------------
// Coverage model
// ---------------------------------------------------------------------------

fn participantForRecord(audit: *const Audit, role: []const u8, rec: *const Record) ExceptionParticipant {
    const id = rec.id orelse rec.source_path;
    var physical_count: usize = 0;
    if (rec.id) |canonical_id| {
        for (audit.records) |candidate| {
            if (candidate.malformed_reason != null) continue;
            if (candidate.id) |candidate_id| {
                if (util.eql(candidate_id, canonical_id)) physical_count += 1;
            }
        }
    }
    return .{
        .role = role,
        .id = id,
        .source_path = if (rec.id == null or physical_count != 1) rec.source_path else null,
    };
}

/// Append the canonical physical record or records denoted by an id. A unique
/// id needs no path; a duplicated id expands to every canonical physical record
/// in deterministic path order with source_path attached. Malformed records are
/// outside the canonical index even when their raw frontmatter carries the id.
/// A missing id remains a logical target participant because no physical
/// provenance exists.
fn appendParticipantsForId(
    participants: *std.ArrayList(ExceptionParticipant),
    gpa: std.mem.Allocator,
    audit: *const Audit,
    role: []const u8,
    id: []const u8,
) !void {
    var indexes: std.ArrayList(usize) = .empty;
    defer indexes.deinit(gpa);
    for (audit.records, 0..) |candidate, i| {
        if (candidate.malformed_reason != null) continue;
        const candidate_id = candidate.id orelse continue;
        if (util.eql(candidate_id, id)) try indexes.append(gpa, i);
    }
    if (indexes.items.len == 0) {
        try participants.append(gpa, .{ .role = role, .id = id });
        return;
    }
    sortRecordIndexesByPath(audit.records, indexes.items);
    for (indexes.items) |i| try participants.append(gpa, participantForRecord(audit, role, &audit.records[i]));
}

fn participantsForRecordAndId(
    audit: *const Audit,
    gpa: std.mem.Allocator,
    record_role: []const u8,
    rec: *const Record,
    id_role: []const u8,
    id: []const u8,
) ![]const ExceptionParticipant {
    var participants: std.ArrayList(ExceptionParticipant) = .empty;
    errdefer participants.deinit(gpa);
    try participants.append(gpa, participantForRecord(audit, record_role, rec));
    try appendParticipantsForId(&participants, gpa, audit, id_role, id);
    return try participants.toOwnedSlice(gpa);
}

fn participantsForIdPair(
    audit: *const Audit,
    gpa: std.mem.Allocator,
    first_role: []const u8,
    first_id: []const u8,
    second_role: []const u8,
    second_id: []const u8,
) ![]const ExceptionParticipant {
    var participants: std.ArrayList(ExceptionParticipant) = .empty;
    errdefer participants.deinit(gpa);
    try appendParticipantsForId(&participants, gpa, audit, first_role, first_id);
    try appendParticipantsForId(&participants, gpa, audit, second_role, second_id);
    return try participants.toOwnedSlice(gpa);
}

fn sortRecordIndexesByPath(records: []const Record, indexes: []usize) void {
    std.mem.sort(usize, indexes, records, struct {
        fn less(all_records: []const Record, a: usize, b: usize) bool {
            return std.mem.order(u8, all_records[a].source_path, all_records[b].source_path) == .lt;
        }
    }.less);
}

fn computeCoverage(audit: *Audit, gpa: std.mem.Allocator) !void {
    // Build a map from poetry record id -> record index for mapped/contest records.
    var poetry_by_type: std.StringHashMapUnmanaged(std.ArrayList(usize)) = .{};
    defer {
        var it = poetry_by_type.iterator();
        while (it.next()) |e| e.value_ptr.deinit(gpa);
        poetry_by_type.deinit(gpa);
    }
    for (audit.records, 0..) |rec, i| {
        if (rec.kind != .poetry or rec.excluded) continue;
        const t = rec.poetry_type.?;
        var list = poetry_by_type.get(t) orelse std.ArrayList(usize).empty;
        try list.append(gpa, i);
        try poetry_by_type.put(gpa, t, list);
    }

    for (audit.records, 0..) |*rec, rec_index| {
        if (rec.kind != .source or rec.excluded) continue;
        if (rec.id == null or rec.malformed_reason != null) continue;
        const expected = audit.policy.expectedTypesForCollection(rec.collection) orelse continue;
        const id = rec.id.?;
        var types: std.ArrayList([]const u8) = .empty;
        var classes: std.ArrayList(CoverageClass) = .empty;
        for (expected) |t| {
            try types.append(gpa, t);
            // Candidates: poetry records of type t claiming this source.
            var best: ?usize = null;
            var mapped_candidates: usize = 0;
            var contested = false;
            var unsupported_claim = false;
            var mapped_poetry_indexes: std.ArrayList(usize) = .empty;
            if (poetry_by_type.get(t)) |list| {
                for (list.items) |pi| {
                    const p = audit.records[pi];
                    if (p.claims.len == 0) continue;
                    var claims_this = false;
                    var valid_claim = false;
                    for (p.claims) |c| {
                        if (c.owner_index == rec_index) {
                            claims_this = true;
                            if (!c.ambiguous) valid_claim = true;
                        }
                    }
                    if (!claims_this) continue;
                    if (p.alignment == .mapped and valid_claim) {
                        mapped_candidates += 1;
                        try mapped_poetry_indexes.append(gpa, pi);
                        if (best == null) best = pi;
                    } else if (p.unsupported_shape) {
                        // An unsupported-shape record claiming this source:
                        // coverage is malformed, never substantive.
                        unsupported_claim = true;
                    } else {
                        contested = true;
                    }
                }
            }
            if (mapped_candidates > 1) {
                // Multiple poetry records of the same type mapped to the same
                // source record: a structural duplicate-coverage finding. The
                // first record is never selected as the answer.
                var participants: std.ArrayList(ExceptionParticipant) = .empty;
                try participants.append(gpa, participantForRecord(audit, "owner", rec));
                sortRecordIndexesByPath(audit.records, mapped_poetry_indexes.items);
                for (mapped_poetry_indexes.items) |pi| try participants.append(gpa, participantForRecord(audit, "poetry", &audit.records[pi]));
                try addException(audit, gpa, .{
                    .kind = "duplicate_coverage",
                    .severity = .structural,
                    .record_id = id,
                    .origin_path = rec.source_path,
                    .detail = try std.fmt.allocPrint(gpa, "multiple {s} poetry records are mapped to this source record", .{t}),
                    .participants = try participants.toOwnedSlice(gpa),
                });
                try classes.append(gpa, .ambiguous_mapping);
            } else if (best) |pi| {
                const p = audit.records[pi];
                const cls = coverageClassForRecord(&p);
                try classes.append(gpa, cls);
            } else if (unsupported_claim) {
                try classes.append(gpa, .malformed);
            } else if (contested) {
                try classes.append(gpa, .ambiguous_mapping);
            } else {
                try classes.append(gpa, .missing);
            }
        }
        rec.coverage_types = try types.toOwnedSlice(gpa);
        rec.coverage_classes = try classes.toOwnedSlice(gpa);
    }

    // Aggregate rows keyed by collection+type.
    var row_map: std.StringHashMapUnmanaged(usize) = .{};
    defer row_map.deinit(gpa);
    var rows: std.ArrayList(CoverageRow) = .empty;
    // Pre-create rows for every eligible collection x type.
    var ec_it = audit.policy.eligible_collections.iterator();
    while (ec_it.next()) |ec| {
        const types = ec.value_ptr.*;
        for (types) |t| {
            const key = try std.fmt.allocPrint(gpa, "{s}\u{0}{s}", .{ ec.key_ptr.*, t });
            try rows.append(gpa, .{ .collection = ec.key_ptr.*, .type_name = t });
            try row_map.put(gpa, key, rows.items.len - 1);
        }
    }
    // Fill.
    for (audit.records) |rec| {
        if (rec.kind != .source or rec.excluded) continue;
        for (rec.coverage_types, rec.coverage_classes) |t, cls| {
            const key = try std.fmt.allocPrint(gpa, "{s}\u{0}{s}", .{ rec.collection, t });
            const ri = row_map.get(key) orelse continue;
            rows.items[ri].expected += 1;
            switch (cls) {
                .missing => rows.items[ri].missing += 1,
                .present_empty => rows.items[ri].present_empty += 1,
                .present_placeholder => rows.items[ri].present_placeholder += 1,
                .present_substantive => rows.items[ri].present_substantive += 1,
                .ambiguous_mapping => rows.items[ri].ambiguous_mapping += 1,
                .malformed => rows.items[ri].malformed += 1,
            }
        }
    }
    std.mem.sort(CoverageRow, rows.items, {}, struct {
        fn less(_: void, a: CoverageRow, b: CoverageRow) bool {
            const ko = std.mem.order(u8, a.collection, b.collection);
            if (ko != .eq) return ko == .lt;
            return std.mem.order(u8, a.type_name, b.type_name) == .lt;
        }
    }.less);
    audit.coverage_rows = try rows.toOwnedSlice(gpa);
}

fn coverageClassForRecord(p: *const Record) CoverageClass {
    if (p.malformed_reason != null) return .malformed;
    const v = p.verse orelse return .malformed;
    if (v.complete_count == 0) {
        if (v.malformed_count > 0) return .malformed;
        return .present_empty;
    }
    if (v.substantive_count > 0) return .present_substantive;
    return .present_placeholder;
}

/// Deterministic "type:class,type:class" summary of a source record's
/// coverage, used identically by report.json and delta comparison.
pub fn coverageSummary(gpa: std.mem.Allocator, rec: *const Record) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    for (rec.coverage_types, rec.coverage_classes) |t, cls| {
        if (buf.items.len > 0) try buf.append(gpa, ',');
        try buf.appendSlice(gpa, t);
        try buf.append(gpa, ':');
        try buf.appendSlice(gpa, cls.jsonName());
    }
    return try buf.toOwnedSlice(gpa);
}

fn coverageClassFromName(name: []const u8) ?CoverageClass {
    inline for (@typeInfo(CoverageClass).@"enum".field_names, 0..) |field_name, i| {
        if (util.eql(name, field_name)) return @fromBackingInt(@intCast(@typeInfo(CoverageClass).@"enum".field_values[i]));
    }
    return null;
}

fn coverageStatesForRecord(gpa: std.mem.Allocator, rec: *const Record) ![]const CoverageState {
    var states: std.ArrayList(CoverageState) = .empty;
    for (rec.coverage_types, rec.coverage_classes) |type_name, class| {
        try states.append(gpa, .{ .type_name = type_name, .state = class });
    }
    return try states.toOwnedSlice(gpa);
}

/// Compact deterministic JSON representation used by human report surfaces
/// when rendering structured schema-v2 coverage deltas. JSON quoting keeps
/// type names containing commas or other punctuation unambiguous.
pub fn coverageStatesJson(gpa: std.mem.Allocator, states: []const CoverageState) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.append(gpa, '[');
    for (states, 0..) |state, i| {
        if (i > 0) try buf.append(gpa, ',');
        try buf.appendSlice(gpa, "{\"type\":");
        try util.appendJsonString(&buf, gpa, state.type_name);
        try buf.appendSlice(gpa, ",\"state\":");
        try util.appendJsonString(&buf, gpa, state.state.jsonName());
        try buf.append(gpa, '}');
    }
    try buf.append(gpa, ']');
    return try buf.toOwnedSlice(gpa);
}

fn coverageStatesEqual(a: []const CoverageState, b: []const CoverageState) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (!util.eql(left.type_name, right.type_name)) return false;
        if (left.state != right.state) return false;
    }
    return true;
}

/// Parse the legacy summary using the ordered type list from the identical
/// policy. Matching full type names makes the parse unambiguous even when a
/// type itself contains a comma or colon.
fn parseCoverageSummaryForTypes(gpa: std.mem.Allocator, summary: []const u8, types: []const []const u8) !?[]const CoverageState {
    var states: std.ArrayList(CoverageState) = .empty;
    var pos: usize = 0;
    for (types, 0..) |type_name, i| {
        if (i > 0) {
            if (pos >= summary.len or summary[pos] != ',') return null;
            pos += 1;
        }
        if (!std.mem.startsWith(u8, summary[pos..], type_name)) return null;
        pos += type_name.len;
        if (pos >= summary.len or summary[pos] != ':') return null;
        pos += 1;
        const start = pos;
        while (pos < summary.len and summary[pos] != ',') pos += 1;
        const state = coverageClassFromName(summary[start..pos]) orelse return null;
        try states.append(gpa, .{ .type_name = type_name, .state = state });
    }
    if (pos != summary.len) return null;
    return try states.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Type totals + density
// ---------------------------------------------------------------------------

fn computeTypeStats(audit: *Audit, gpa: std.mem.Allocator) !void {
    audit.type_stats = try buildTypeStats(audit, gpa, &.{});
}

/// Type totals within a collection scope. `filter` empty means the whole tree.
pub fn typeStatsScoped(audit: *const Audit, gpa: std.mem.Allocator, filter: []const []const u8) ![]TypeStats {
    return buildTypeStats(audit, gpa, filter);
}

fn buildTypeStats(audit: *const Audit, gpa: std.mem.Allocator, filter: []const []const u8) ![]TypeStats {
    // Distinct types across poetry records and coverage expectations.
    var names: std.StringHashMapUnmanaged(void) = .{};
    defer names.deinit(gpa);
    var pc_it = audit.policy.poetry_collections.iterator();
    while (pc_it.next()) |pc| try names.put(gpa, pc.value_ptr.*, {});
    var ec_it = audit.policy.eligible_collections.iterator();
    while (ec_it.next()) |ec| {
        for (ec.value_ptr.*) |t| try names.put(gpa, t, {});
    }
    var name_list: std.ArrayList([]const u8) = .empty;
    var it = names.iterator();
    while (it.next()) |e| try name_list.append(gpa, e.key_ptr.*);
    util.sortStrings(gpa, name_list.items);

    var stats: std.ArrayList(TypeStats) = .empty;
    for (name_list.items) |t| {
        var s: TypeStats = .{ .type_name = t };
        for (audit.records) |rec| {
            if (rec.kind != .poetry or rec.excluded) continue;
            if (!recordInScope(audit, &rec, filter)) continue;
            if (rec.malformed_reason != null) continue; // no verse analyzed
            if (!util.eql(rec.poetry_type.?, t)) continue;
            s.records += 1;
            if (rec.unsupported_shape) {
                // Unsupported shapes never grant units; each such record is
                // reported as one malformed/unsupported unit.
                s.malformed_units += 1;
                continue;
            }
            if (rec.verse) |v| {
                s.verse_units += v.complete_count;
                s.placeholder_units += v.placeholder_count;
                s.substantive_units += v.substantive_count;
                s.malformed_units += v.malformed_count;
            }
        }
        try stats.append(gpa, s);
    }
    return try stats.toOwnedSlice(gpa);
}

fn computeDensity(audit: *Audit, gpa: std.mem.Allocator) !void {
    audit.type_densities = try buildDensity(audit, gpa, audit.type_stats, &.{});
}

/// Density within a collection scope. `filter` empty means the whole tree.
pub fn typeDensitiesScoped(audit: *const Audit, gpa: std.mem.Allocator, type_stats: []const TypeStats, filter: []const []const u8) ![]TypeDensity {
    return buildDensity(audit, gpa, type_stats, filter);
}

fn buildDensity(audit: *const Audit, gpa: std.mem.Allocator, type_stats: []const TypeStats, filter: []const []const u8) ![]TypeDensity {
    const DensityRec = struct { id: []const u8, count: usize };
    var densities: std.ArrayList(TypeDensity) = .empty;
    for (type_stats) |st| {
        var td: TypeDensity = .{ .type_name = st.type_name };
        // Records of this type with their unit counts.
        var counts: std.ArrayList(DensityRec) = .empty;
        defer counts.deinit(gpa);
        for (audit.records) |rec| {
            if (rec.kind != .poetry or rec.excluded) continue;
            if (!recordInScope(audit, &rec, filter)) continue;
            if (rec.malformed_reason != null or rec.unsupported_shape) continue; // no id/verse; reported as structural
            if (!util.eql(rec.poetry_type.?, st.type_name)) continue;
            const n = if (rec.verse) |v| v.complete_count else 0;
            try counts.append(gpa, .{ .id = rec.id.?, .count = n });
        }
        std.mem.sort(DensityRec, counts.items, {}, struct {
            fn less(_: void, a: DensityRec, b: DensityRec) bool {
                if (a.count != b.count) return a.count < b.count;
                return std.mem.order(u8, a.id, b.id) == .lt;
            }
        }.less);

        // Distribution count -> records.
        var dist: std.ArrayList(DensityEntry) = .empty;
        const band_set = audit.policy.density_bands.get(st.type_name);
        var i: usize = 0;
        while (i < counts.items.len) {
            var j = i;
            while (j < counts.items.len and counts.items[j].count == counts.items[i].count) j += 1;
            try dist.append(gpa, .{ .unit_count = counts.items[i].count, .record_count = j - i });
            const in_band = if (band_set) |bs| blk: {
                var inb = false;
                for (bs) |n| {
                    if (n == counts.items[i].count) {
                        inb = true;
                        break;
                    }
                }
                break :blk inb;
            } else false;
            if (in_band) {
                td.in_band_records += j - i;
            } else {
                td.out_of_band_records += j - i;
            }
            i = j;
        }
        td.distribution = try dist.toOwnedSlice(gpa);

        if (counts.items.len > 0) {
            td.lowest_count = counts.items[0].count;
            td.highest_count = counts.items[counts.items.len - 1].count;
            var lo: std.ArrayList([]const u8) = .empty;
            for (counts.items) |c| {
                if (c.count == td.lowest_count) try lo.append(gpa, c.id);
            }
            var hi: std.ArrayList([]const u8) = .empty;
            for (counts.items) |c| {
                if (c.count == td.highest_count) try hi.append(gpa, c.id);
            }
            td.lowest = try lo.toOwnedSlice(gpa);
            td.highest = try hi.toOwnedSlice(gpa);
        }
        try densities.append(gpa, td);
    }
    return try densities.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Collection scope
// ---------------------------------------------------------------------------

/// Physical-collection membership: an empty filter selects everything, and a
/// non-empty filter selects records whose own physical collection (the first
/// path component under the content root) is listed.
fn physicalInScope(collection: []const u8, filter: []const []const u8) bool {
    if (filter.len == 0) return true;
    for (filter) |c| {
        if (util.eql(c, collection)) return true;
    }
    return false;
}

/// True when the record belongs to the selected scope. `--collection` names
/// **eligible source collections**: a source record is in scope when its
/// physical collection is selected; a poetry record is in scope when any of
/// its resolved owner claims resolve to a source record in a selected
/// collection (this is what keeps a mapped poem visible in its source's
/// report). Unmapped poetry falls back to physical-collection membership.
/// Every section of a filtered report uses exactly this rule, so totals,
/// verse totals, coverage, density, alignment, exceptions, deltas, per-record
/// output, and exit-code findings always describe the same population.
pub fn recordInScope(audit: *const Audit, rec: *const Record, filter: []const []const u8) bool {
    if (filter.len == 0) return true;
    if (rec.kind == .poetry) {
        for (rec.claims) |c| {
            if (c.owner_index < audit.records.len and audit.records[c.owner_index].kind == .source and physicalInScope(audit.records[c.owner_index].collection, filter)) return true;
        }
    }
    return physicalInScope(rec.collection, filter);
}

fn exactMappingTargetInScope(audit: *const Audit, target: []const u8, filter: []const []const u8) bool {
    const hits = audit.index.get(target) orelse return false;
    for (hits) |i| {
        if (audit.records[i].kind == .source and physicalInScope(audit.records[i].collection, filter)) return true;
    }
    return false;
}

/// Map an exception's `record_id` (a canonical id or a content-root-relative
/// path) back to its record so exceptions can be scoped by the same rule.
fn recordIdInScope(audit: *const Audit, record_id: []const u8, filter: []const []const u8) bool {
    if (filter.len == 0) return true;
    if (audit.index.get(record_id)) |hits| {
        for (hits) |i| {
            if (recordInScope(audit, &audit.records[i], filter)) return true;
        }
        // An indexed id is scoped exclusively by its physical participant
        // records. Falling through to the lexical id path would mis-scope an
        // explicit override such as other/Duplicate.md claiming lorelog/X.
        // Physical-path diagnostics carry origin_path instead of relying on
        // this canonical-id lookup fallback.
        return false;
    }
    return physicalInScope(collectionOfPath(record_id), filter);
}

/// Scope an exception by its most specific provenance. Exact-mapping policy
/// exceptions belong to the scope of either side of the declared mapping: a
/// stale key has no record to map back to, but a resolved target still names
/// the source collection that owns the mapping. Collection-role diagnostics
/// use their policy collection directly. Canonical/population diagnostics
/// (for example duplicate_id) intentionally use the canonical participant
/// set; record-authored diagnostics use the physical origin record even when
/// their display record_id collides with another record's explicit canonical
/// id. The origin is resolved through recordInScope so diagnostics authored
/// by a mapped poem remain visible in that poem's source-collection report.
pub fn exceptionInScope(audit: *const Audit, e: *const Exception, filter: []const []const u8) bool {
    if (filter.len == 0) return true;
    if (e.scope_target) |target| {
        if (audit.index.get(e.record_id)) |hits| {
            for (hits) |i| {
                if (recordInScope(audit, &audit.records[i], filter)) return true;
            }
        }
        return exactMappingTargetInScope(audit, target, filter);
    }
    if (e.scope_collection) |collection| {
        return physicalInScope(collection, filter);
    }
    if (e.origin_path) |path| {
        if (audit.path_index.get(path)) |i| return recordInScope(audit, &audit.records[i], filter);
        return physicalInScope(collectionOfPath(path), filter);
    }
    return recordIdInScope(audit, e.record_id, filter);
}

// ---------------------------------------------------------------------------
// Delta mode
// ---------------------------------------------------------------------------

const legacy_ambiguous_parent_duplicate_detail = "parent resolves to multiple source records with the same canonical id";

pub const DeltaError = error{
    MalformedPreviousReport,
    UnsupportedFormatId,
    UnsupportedSchemaVersion,
    ModeMismatch,
    SourceRootMismatch,
    MissingPolicyDigest,
    PolicyIdentityMismatch,
    CollectionFilterMismatch,
    OutOfMemory,
};

const PreviousDeltaRecord = struct {
    source_path: []const u8,
    coverage: []const u8,
    coverage_states: []const CoverageState,
    verse: usize,
    alignment: []const u8,
    placeholder: usize,
    substantive: usize,
    malformed: bool,
};

fn sortDeltaChanges(changes: []DeltaChange, comptime include_source_path: bool) void {
    std.mem.sort(DeltaChange, changes, {}, struct {
        fn less(_: void, a: DeltaChange, b: DeltaChange) bool {
            const ko = std.mem.order(u8, a.kind, b.kind);
            if (ko != .eq) return ko == .lt;
            const ro = std.mem.order(u8, a.record_id orelse "", b.record_id orelse "");
            if (ro != .eq) return ro == .lt;
            if (!include_source_path) return false;
            const ap = a.source_path orelse "";
            const bp = b.source_path orelse "";
            return std.mem.order(u8, ap, bp) == .lt;
        }
    }.less);
}

fn jsonNullableStringValid(v: std.json.Value, key: []const u8) bool {
    if (v != .object) return false;
    const field = v.object.get(key) orelse return false;
    return field == .null or field == .string;
}

fn jsonNonnegativeIntegerValid(v: std.json.Value, key: []const u8) bool {
    if (v != .object) return false;
    const field = v.object.get(key) orelse return false;
    return field == .integer and field.integer >= 0;
}

fn validEvidenceName(name: []const u8) bool {
    return util.eql(name, "parent") or util.eql(name, "relation") or util.eql(name, "policy");
}

fn validAlignmentName(name: []const u8) bool {
    inline for (@typeInfo(AlignmentStatus).@"enum".field_names) |field_name| {
        if (util.eql(name, field_name)) return true;
    }
    return false;
}

fn validatePreviousRecordShape(rv: std.json.Value) DeltaError!void {
    if (rv != .object) return error.MalformedPreviousReport;

    const id_field = rv.object.get("id") orelse return error.MalformedPreviousReport;
    if (id_field != .null and id_field != .string) return error.MalformedPreviousReport;

    const kind = jsonGetString(rv, "kind") orelse return error.MalformedPreviousReport;
    const kind_source = util.eql(kind, "source");
    if (!kind_source and !util.eql(kind, "poetry") and !util.eql(kind, "other")) return error.MalformedPreviousReport;

    _ = jsonGetString(rv, "collection") orelse return error.MalformedPreviousReport;
    _ = jsonGetString(rv, "source_path") orelse return error.MalformedPreviousReport;
    if (!jsonNullableStringValid(rv, "status")) return error.MalformedPreviousReport;
    if (!jsonNullableStringValid(rv, "poetry_type")) return error.MalformedPreviousReport;
    if (!jsonNullableStringValid(rv, "alignment")) return error.MalformedPreviousReport;
    if (!jsonNullableStringValid(rv, "owner")) return error.MalformedPreviousReport;
    if (rv.object.get("alignment").? == .string and !validAlignmentName(rv.object.get("alignment").?.string)) return error.MalformedPreviousReport;

    const evidence = rv.object.get("evidence") orelse return error.MalformedPreviousReport;
    if (evidence != .array) return error.MalformedPreviousReport;
    for (evidence.array.items) |item| {
        if (item != .string or !validEvidenceName(item.string)) return error.MalformedPreviousReport;
    }

    if (!jsonNonnegativeIntegerValid(rv, "verse_units")) return error.MalformedPreviousReport;
    if (!jsonNonnegativeIntegerValid(rv, "placeholder_units")) return error.MalformedPreviousReport;
    if (!jsonNonnegativeIntegerValid(rv, "substantive_units")) return error.MalformedPreviousReport;
    if (!jsonNonnegativeIntegerValid(rv, "malformed_units")) return error.MalformedPreviousReport;
    const density = rv.object.get("density_in_band") orelse return error.MalformedPreviousReport;
    if (density != .bool) return error.MalformedPreviousReport;

    const coverage = rv.object.get("coverage") orelse return error.MalformedPreviousReport;
    if (kind_source) {
        if (coverage != .string) return error.MalformedPreviousReport;
    } else if (coverage != .null) return error.MalformedPreviousReport;
}

fn findPreviousRow(rows: []const PreviousDeltaRecord, rec: *const Record, require_path_match: bool) ?usize {
    for (rows, 0..) |row, i| {
        if (util.eql(row.source_path, rec.source_path)) return i;
    }
    if (require_path_match) return null;

    var canonical_index: ?usize = null;
    var canonical_count: usize = 0;
    for (rows, 0..) |row, i| {
        if (row.malformed) continue;
        canonical_count += 1;
        canonical_index = i;
    }
    return if (canonical_count == 1) canonical_index else null;
}

const DeltaCoverageMode = enum {
    legacy,
    structured,
};

fn appendRecordDelta(
    changes: *std.ArrayList(DeltaChange),
    gpa: std.mem.Allocator,
    rec: *const Record,
    id: ?[]const u8,
    p: PreviousDeltaRecord,
    mode: DeltaCoverageMode,
) !void {
    if (rec.kind == .source) {
        const cur = try coverageSummary(gpa, rec);
        const cur_states = try coverageStatesForRecord(gpa, rec);
        const legacy_changed = !util.eql(p.coverage, cur);
        const structured_changed = !coverageStatesEqual(p.coverage_states, cur_states);
        const changed = if (mode == .legacy) legacy_changed else structured_changed;
        if (changed) {
            try changes.append(gpa, .{
                .kind = "coverage_changed",
                .record_id = id,
                .from = p.coverage,
                .to = cur,
                .coverage_from = p.coverage_states,
                .coverage_to = cur_states,
                .source_path = rec.source_path,
            });
        }
    } else if (rec.kind == .poetry) {
        if (p.alignment.len > 0 and rec.alignment != null and !util.eql(p.alignment, rec.alignment.?.jsonName())) {
            const from = p.alignment;
            const to = rec.alignment.?.jsonName();
            if (util.eql(from, "orphan")) {
                try changes.append(gpa, .{ .kind = "newly_resolved", .record_id = id, .from = from, .to = to, .source_path = rec.source_path });
            } else if (util.eql(to, "orphan")) {
                try changes.append(gpa, .{ .kind = "newly_orphaned", .record_id = id, .from = from, .to = to, .source_path = rec.source_path });
            } else {
                try changes.append(gpa, .{ .kind = "mapping_changed", .record_id = id, .from = from, .to = to, .source_path = rec.source_path });
            }
        }
        const cur_verse = if (rec.verse) |v| v.complete_count else 0;
        if (p.verse != cur_verse) {
            try changes.append(gpa, .{ .kind = "verse_changed", .record_id = id, .from = try std.fmt.allocPrint(gpa, "{d}", .{p.verse}), .to = try std.fmt.allocPrint(gpa, "{d}", .{cur_verse}), .source_path = rec.source_path });
        }
        const cur_sub = if (rec.verse) |v| v.substantive_count else 0;
        if (p.placeholder > 0 and p.substantive == 0 and cur_sub > 0) {
            try changes.append(gpa, .{ .kind = "placeholder_to_substantive", .record_id = id, .source_path = rec.source_path });
        }
    }
}

/// Strict delta compatibility: a previous report is only comparable when it
/// carries the exact format id, the exact supported schema version, the same
/// mode, the same source-root label, an identical policy digest, and the same
/// collection-filter semantics. Missing compatibility fields are rejected,
/// never treated as optional; filtered and unfiltered populations are never
/// compared as though they were the same.
pub fn compareDelta(audit: *Audit, gpa: std.mem.Allocator, previous: std.json.Value, current_filter: []const []const u8) DeltaError!void {
    if (previous != .object) return error.MalformedPreviousReport;

    const format_id = jsonGetString(previous, "format_id") orelse return error.MalformedPreviousReport;
    if (!util.eql(format_id, util.format_id)) return error.UnsupportedFormatId;

    const schema = previous.object.get("schema_version") orelse return error.MalformedPreviousReport;
    if (schema != .integer or schema.integer != util.report_schema_version) return error.UnsupportedSchemaVersion;
    audit.previous_report_schema = @intCast(schema.integer);

    const mode = jsonGetString(previous, "mode") orelse return error.MalformedPreviousReport;
    if (!util.eql(mode, "poetry")) return error.ModeMismatch;

    const prev_root = jsonGetString(previous, "source_root_label") orelse return error.MalformedPreviousReport;
    if (!util.eql(prev_root, audit.source_root_label)) return error.SourceRootMismatch;

    const prev_digest = jsonGetString(previous, "policy_digest") orelse return error.MissingPolicyDigest;
    if (!util.eql(prev_digest, audit.policy_digest)) return error.PolicyIdentityMismatch;
    audit.previous_policy_digest = prev_digest;

    const prev_filter = previous.object.get("collection_filter") orelse return error.MalformedPreviousReport;
    if (prev_filter != .array) return error.MalformedPreviousReport;
    if (prev_filter.array.items.len != current_filter.len) return error.CollectionFilterMismatch;
    // Compare as sets: the collection_filter is a selection semantics, not an
    // ordered argument list, so `--collection=a --collection=b` and
    // `--collection=b --collection=a` are the same population.
    var prev_names: std.ArrayList([]const u8) = .empty;
    defer prev_names.deinit(gpa);
    for (prev_filter.array.items) |item| {
        if (item != .string) return error.MalformedPreviousReport;
        try prev_names.append(gpa, item.string);
    }
    util.sortStrings(gpa, prev_names.items);
    var cur_names: std.ArrayList([]const u8) = .empty;
    defer cur_names.deinit(gpa);
    for (current_filter) |c| try cur_names.append(gpa, c);
    util.sortStrings(gpa, cur_names.items);
    for (prev_names.items, 0..) |p, i| {
        if (!util.eql(p, cur_names.items[i])) return error.CollectionFilterMismatch;
    }

    // Global identity metadata was introduced after the original schema-v1
    // byte contract, so it is optional input. When present it must be exact;
    // it lets a filtered baseline name duplicates whose physical participants
    // were outside that filter without serializing the participant rows.
    var prev_global_duplicate_ids: std.StringHashMapUnmanaged(void) = .{};
    defer prev_global_duplicate_ids.deinit(gpa);
    var has_global_identity = false;
    if (previous.object.get("identity")) |identity_value| {
        if (identity_value != .object) return error.MalformedPreviousReport;
        const completeness = jsonGetString(identity_value, "completeness") orelse return error.MalformedPreviousReport;
        if (!util.eql(completeness, "global")) return error.MalformedPreviousReport;
        const duplicate_ids = identity_value.object.get("duplicate_canonical_ids") orelse return error.MalformedPreviousReport;
        if (duplicate_ids != .array) return error.MalformedPreviousReport;
        for (duplicate_ids.array.items) |item| {
            if (item != .string) return error.MalformedPreviousReport;
            try prev_global_duplicate_ids.put(gpa, item.string, {});
        }
        has_global_identity = true;
    }

    // Schema-v1 exception rows are part of the strict input shape. They are
    // also legacy evidence: malformed_record rows are keyed by physical
    // source_path in current reports, while older rows could use a canonical
    // id; duplicate_id rows are a conservative fallback when global identity
    // metadata is absent from a filtered legacy report.
    const prev_exceptions = previous.object.get("exceptions") orelse return error.MalformedPreviousReport;
    if (prev_exceptions != .array) return error.MalformedPreviousReport;
    var malformed_previous: std.StringHashMapUnmanaged(void) = .{};
    defer malformed_previous.deinit(gpa);
    var prev_duplicate_ids: std.StringHashMapUnmanaged(void) = .{};
    defer prev_duplicate_ids.deinit(gpa);
    for (prev_exceptions.array.items) |ev| {
        if (ev != .object) return error.MalformedPreviousReport;
        const exception_kind = jsonGetString(ev, "kind") orelse return error.MalformedPreviousReport;
        const severity = jsonGetString(ev, "severity") orelse return error.MalformedPreviousReport;
        const exception_record_id = jsonGetString(ev, "record_id") orelse return error.MalformedPreviousReport;
        const detail = jsonGetString(ev, "detail") orelse return error.MalformedPreviousReport;
        if (!util.eql(severity, "structural") and !util.eql(severity, "finding") and !util.eql(severity, "info")) return error.MalformedPreviousReport;
        if (util.eql(exception_kind, "malformed_record")) {
            try malformed_previous.put(gpa, exception_record_id, {});
        } else if (util.eql(exception_kind, "duplicate_id")) {
            if (!util.eql(detail, legacy_ambiguous_parent_duplicate_detail)) {
                try prev_duplicate_ids.put(gpa, exception_record_id, {});
            }
        }
    }

    const prev_records = if (previous.object.get("records")) |r| switch (r) {
        .array => |rows| rows.items,
        else => return error.MalformedPreviousReport,
    } else return error.MalformedPreviousReport;

    // Schema v2 compares physical report rows. Rows with the same canonical
    // id are grouped together, then matched by source_path when the id is not
    // a unique physical key; rows without an id are keyed only by source_path.
    var prev_map: std.StringHashMapUnmanaged(std.ArrayList(PreviousDeltaRecord)) = .{};
    defer {
        var it = prev_map.iterator();
        while (it.next()) |entry| entry.value_ptr.deinit(gpa);
        prev_map.deinit(gpa);
    }
    var prev_no_id_map: std.StringHashMapUnmanaged(PreviousDeltaRecord) = .{};
    defer prev_no_id_map.deinit(gpa);
    var previous_paths: std.StringHashMapUnmanaged(void) = .{};
    defer previous_paths.deinit(gpa);

    // Schema-v1 identity remains canonical. Malformed rows are report rows,
    // not canonical graph entities, so they never contribute to duplicate
    // counts. Global duplicate metadata (or the filtered legacy diagnostic
    // fallback) can complete counts that scoped rows cannot represent.
    var prev_counts: std.StringHashMapUnmanaged(usize) = .{};
    defer prev_counts.deinit(gpa);

    for (prev_records) |rv| {
        try validatePreviousRecordShape(rv);
        const source_path = jsonGetString(rv, "source_path").?;
        if (previous_paths.contains(source_path)) return error.MalformedPreviousReport;
        try previous_paths.put(gpa, source_path, {});

        const id_field = rv.object.get("id").?;
        const id_opt: ?[]const u8 = if (id_field == .string) id_field.string else null;
        const kind = jsonGetString(rv, "kind").?;
        const collection = jsonGetString(rv, "collection").?;
        const align_status = jsonGetString(rv, "alignment") orelse "";
        const verse_n = jsonGetInteger(rv, "verse_units").?;
        const ph = jsonGetInteger(rv, "placeholder_units").?;
        const sub = jsonGetInteger(rv, "substantive_units").?;
        const id_malformed = if (id_opt) |id| malformed_previous.contains(id) else false;
        const malformed_prior = id_malformed or malformed_previous.contains(source_path);

        var cov: []const u8 = "";
        var coverage_states: []const CoverageState = &.{};
        if (util.eql(kind, "source")) {
            const prior_types = audit.policy.expectedTypesForCollection(collection) orelse return error.MalformedPreviousReport;
            cov = rv.object.get("coverage").?.string;
            const status = jsonGetString(rv, "status");
            const id_excluded = if (id_opt) |id| audit.policy.isExcludedId(id) else false;
            const excluded = audit.policy.isExcludedStatus(status) or id_excluded;
            if (excluded or malformed_prior) {
                if (cov.len != 0) return error.MalformedPreviousReport;
            } else {
                coverage_states = (try parseCoverageSummaryForTypes(gpa, cov, prior_types)) orelse return error.MalformedPreviousReport;
            }
        }

        const row: PreviousDeltaRecord = .{
            .source_path = source_path,
            .coverage = cov,
            .coverage_states = coverage_states,
            .verse = verse_n,
            .alignment = align_status,
            .placeholder = ph,
            .substantive = sub,
            .malformed = malformed_prior,
        };
        if (id_opt) |id| {
            if (!malformed_prior) try prev_counts.put(gpa, id, (prev_counts.get(id) orelse 0) + 1);
            if (prev_map.getPtr(id)) |rows| {
                try rows.append(gpa, row);
            } else {
                var rows: std.ArrayList(PreviousDeltaRecord) = .empty;
                try rows.append(gpa, row);
                try prev_map.put(gpa, id, rows);
            }
        } else {
            try prev_no_id_map.put(gpa, source_path, row);
        }
    }

    var prev_global_dup_it = prev_global_duplicate_ids.iterator();
    while (prev_global_dup_it.next()) |e| {
        if ((prev_counts.get(e.key_ptr.*) orelse 0) < 2) try prev_counts.put(gpa, e.key_ptr.*, 2);
    }
    // Unfiltered schema-v1 rows are a complete canonical population, so their
    // record counts decide whether duplicate_id described a real duplicated
    // population. Filtered legacy rows are incomplete; without global identity
    // metadata, non-overloaded duplicate_id diagnostics remain the only
    // available evidence and are applied conservatively.
    if (!has_global_identity and current_filter.len != 0) {
        var prev_dup_it = prev_duplicate_ids.iterator();
        while (prev_dup_it.next()) |e| {
            if ((prev_counts.get(e.key_ptr.*) orelse 0) < 2) try prev_counts.put(gpa, e.key_ptr.*, 2);
        }
    }

    // Only unique, non-malformed canonical rows participate in the legacy
    // schema-v1 delta surface. Schema v2 still uses the complete physical row
    // groups above so duplicated ids can be attributed by source_path.
    var prev_legacy_map: std.StringHashMapUnmanaged(PreviousDeltaRecord) = .{};
    defer prev_legacy_map.deinit(gpa);
    var legacy_build_it = prev_map.iterator();
    while (legacy_build_it.next()) |entry| {
        const id = entry.key_ptr.*;
        if ((prev_counts.get(id) orelse 0) != 1) continue;
        for (entry.value_ptr.items) |row| {
            if (!row.malformed) {
                try prev_legacy_map.put(gpa, id, row);
                break;
            }
        }
    }

    var cur_counts: std.StringHashMapUnmanaged(usize) = .{};
    defer cur_counts.deinit(gpa);
    for (audit.records) |rec| {
        if (rec.malformed_reason != null) continue;
        const id = rec.id orelse continue;
        // Delta identity uniqueness is global. A filter may hide the other
        // duplicate participant, but it must never make a duplicated canonical
        // id look comparable again on the legacy surface.
        const hits = audit.index.get(id) orelse continue;
        try cur_counts.put(gpa, id, hits.len);
    }

    var changes_v1: std.ArrayList(DeltaChange) = .empty;
    var changes_v2: std.ArrayList(DeltaChange) = .empty;
    var legacy_seen: std.StringHashMapUnmanaged(void) = .{};
    defer legacy_seen.deinit(gpa);
    var structured_seen: std.StringHashMapUnmanaged(void) = .{};
    defer structured_seen.deinit(gpa);

    // Only the filtered population is compared; the previous report is from
    // the same filtered population by construction (filter identity enforced
    // above), so out-of-scope current records are never misread as added.
    for (audit.records) |rec| {
        if (!recordInScope(audit, &rec, current_filter)) continue;
        const id = rec.id orelse {
            // ID-less rows have no legacy representation. In schema v2 their
            // already-validated unique source_path is their physical identity.
            if (prev_no_id_map.get(rec.source_path)) |row| {
                try structured_seen.put(gpa, rec.source_path, {});
                try appendRecordDelta(&changes_v2, gpa, &rec, null, row, .structured);
            } else {
                try changes_v2.append(gpa, .{ .kind = "added_record", .record_id = null, .source_path = rec.source_path });
            }
            continue;
        };

        // Legacy canonical identity is comparable only when unique on both
        // sides. Malformed current records are not canonical entities and are
        // omitted from v1, exactly as main's duplicate-aware delta does.
        if (rec.malformed_reason == null) {
            const current_unique = (cur_counts.get(id) orelse 0) == 1;
            const previous_duplicated = (prev_counts.get(id) orelse 0) > 1;
            if (current_unique and !previous_duplicated) {
                if (prev_legacy_map.get(id)) |row| {
                    try legacy_seen.put(gpa, id, {});
                    try appendRecordDelta(&changes_v1, gpa, &rec, id, row, .legacy);
                } else {
                    try changes_v1.append(gpa, .{ .kind = "added_record", .record_id = id, .source_path = rec.source_path });
                }
            } else if (prev_legacy_map.contains(id)) {
                // The canonical id still exists but is not comparable. Do not
                // also report its unique previous row as removed.
                try legacy_seen.put(gpa, id, {});
            }
        }

        // Schema v2 uses physical row identity. A unique non-malformed canonical
        // id may match one non-malformed prior row even across a path move;
        // duplicated ids and malformed rows require the exact source_path, and
        // unmatched physical rows become coherent add/remove pairs.
        var structured_row: ?PreviousDeltaRecord = null;
        if (prev_map.get(id)) |rows| {
            const require_path_match = rec.malformed_reason != null or (cur_counts.get(id) orelse 0) != 1;
            if (findPreviousRow(rows.items, &rec, require_path_match)) |row_index| {
                structured_row = rows.items[row_index];
                try structured_seen.put(gpa, rows.items[row_index].source_path, {});
            }
        }
        if (structured_row) |row| {
            try appendRecordDelta(&changes_v2, gpa, &rec, id, row, .structured);
        } else {
            try changes_v2.append(gpa, .{ .kind = "added_record", .record_id = id, .source_path = rec.source_path });
        }
    }

    var legacy_it = prev_legacy_map.iterator();
    while (legacy_it.next()) |entry| {
        if (!legacy_seen.contains(entry.key_ptr.*) and (cur_counts.get(entry.key_ptr.*) orelse 0) <= 1) {
            try changes_v1.append(gpa, .{ .kind = "removed_record", .record_id = entry.key_ptr.*, .source_path = entry.value_ptr.source_path });
        }
    }
    var structured_it = prev_map.iterator();
    while (structured_it.next()) |entry| {
        for (entry.value_ptr.items) |row| {
            if (!structured_seen.contains(row.source_path)) {
                try changes_v2.append(gpa, .{ .kind = "removed_record", .record_id = entry.key_ptr.*, .source_path = row.source_path });
            }
        }
    }
    var no_id_it = prev_no_id_map.iterator();
    while (no_id_it.next()) |entry| {
        if (!structured_seen.contains(entry.key_ptr.*)) {
            try changes_v2.append(gpa, .{ .kind = "removed_record", .record_id = null, .source_path = entry.value_ptr.source_path });
        }
    }
    sortDeltaChanges(changes_v1.items, false);
    sortDeltaChanges(changes_v2.items, true);
    audit.delta = try changes_v1.toOwnedSlice(gpa);
    audit.delta_v2 = try changes_v2.toOwnedSlice(gpa);
}

fn jsonGetString(v: std.json.Value, key: []const u8) ?[]const u8 {
    if (v != .object) return null;
    const f = v.object.get(key) orelse return null;
    return switch (f) {
        .string => |s| s,
        else => null,
    };
}

fn jsonGetInteger(v: std.json.Value, key: []const u8) ?usize {
    if (v != .object) return null;
    const f = v.object.get(key) orelse return null;
    return switch (f) {
        .integer => |i| if (i >= 0) std.math.cast(usize, i) else null,
        else => null,
    };
}

test "top level pages have no collection prefix" {
    try std.testing.expectEqualStrings("", collectionOfPath("index.md"));
    try std.testing.expectEqualStrings("posts", collectionOfPath("posts/index.md"));
}

test "legacy coverage summary parse uses ordered policy type names" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const types = [_][]const u8{ "haiku,experimental", "limerick:weird" };
    const parsed = (try parseCoverageSummaryForTypes(a, "haiku,experimental:missing,limerick:weird:present_substantive", &types)).?;
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqual(CoverageClass.missing, parsed[0].state);
    try std.testing.expectEqual(CoverageClass.present_substantive, parsed[1].state);
    try std.testing.expect((try parseCoverageSummaryForTypes(a, "haiku,experimental:unknown", &types)) == null);
}

test "discovery reports symlinks as info exceptions without following them" {
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "content/posts");
    try tmp.dir.createDirPath(io, "outside");
    try tmp.dir.writeFile(io, .{ .sub_path = "content/posts/real.md", .data = "# Real\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "outside/secret.md", .data = "# Secret\n" });
    try tmp.dir.symLink(io, "real.md", "content/posts/swapped.md", .{});
    try tmp.dir.symLink(io, "../../outside", "content/posts/linked", .{ .is_directory = true });

    const audit = try run(io, a, tmp.dir, .{ .root_dir = ".", .content_root = "content", .out_dir = "out" });
    try std.testing.expectEqual(@as(usize, 1), audit.records.len);
    try std.testing.expectEqualStrings("posts/real.md", audit.records[0].source_path);
    try std.testing.expectEqual(@as(usize, 2), audit.exceptions.len);
    const expected = [_][]const u8{ "posts/linked", "posts/swapped.md" };
    for (audit.exceptions, expected) |e, path| {
        try std.testing.expectEqualStrings("skipped_entry", e.kind);
        try std.testing.expectEqual(Severity.info, e.severity);
        try std.testing.expectEqualStrings(path, e.record_id);
        try std.testing.expectEqualStrings("symlink skipped; discovery never follows symlinks", e.detail);
        try std.testing.expect(exceptionInScope(&audit, &e, &.{"posts"}));
        try std.testing.expect(!exceptionInScope(&audit, &e, &.{"other"}));
    }
}

test "discovery depth is not bounded by the open file limit" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const depth = 160;
    var path: std.ArrayList(u8) = .empty;
    try path.appendSlice(a, "content");
    for (0..depth) |_| try path.appendSlice(a, "/d");
    try tmp.dir.createDirPath(io, path.items);
    try path.appendSlice(a, "/deep.md");
    try tmp.dir.writeFile(io, .{ .sub_path = path.items, .data = "# Deep\n" });

    const saved = try std.posix.getrlimit(.NOFILE);
    try std.posix.setrlimit(.NOFILE, .{ .cur = @min(saved.cur, 64), .max = saved.max });
    defer std.posix.setrlimit(.NOFILE, saved) catch {};
    const discovery = try discoverFiles(io, a, tmp.dir, "content", "", null, .markdown);
    try std.testing.expectEqual(@as(usize, 1), discovery.pages.len);
    try std.testing.expectEqualStrings(path.items["content/".len..], discovery.pages[0]);
}
