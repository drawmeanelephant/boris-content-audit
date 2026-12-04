//! CLI parsing for boris-content-audit.
//!
//! Both `--flag=value` and `--flag value` forms are accepted. Usage errors
//! map to exit code 2.

const std = @import("std");
const util = @import("util.zig");
const identity = @import("identity.zig");

/// Audit-tool release id printed by `--version`/`-V`. Report schema v2
/// exposes the Boris grammar pin and implementation version separately.
pub const tool_id = util.release_id;

pub const Mode = enum {
    poetry,
    /// Rule-pack driven generic source audit (`--rules`, findings.v1).
    generic,

    pub fn parse(s: []const u8) ?Mode {
        if (util.eql(s, "poetry")) return .poetry;
        if (util.eql(s, "generic")) return .generic;
        return null;
    }

    pub fn jsonName(self: Mode) []const u8 {
        return @tagName(self);
    }
};

pub const Format = enum {
    json,
    markdown,
    html,
    all,

    pub fn parse(s: []const u8) ?Format {
        if (util.eql(s, "json")) return .json;
        if (util.eql(s, "markdown") or util.eql(s, "md")) return .markdown;
        if (util.eql(s, "html")) return .html;
        if (util.eql(s, "all")) return .all;
        return null;
    }

    pub fn includeJson(self: Format) bool {
        return self == .json or self == .all;
    }
    pub fn includeMarkdown(self: Format) bool {
        return self == .markdown or self == .all;
    }
    pub fn includeHtml(self: Format) bool {
        return self == .html or self == .all;
    }

    pub fn cliName(self: Format) []const u8 {
        return switch (self) {
            .json => "json",
            .markdown => "markdown",
            .html => "html",
            .all => "all",
        };
    }
};

pub const FailOn = enum {
    none,
    structural,
    policy,

    pub fn parse(s: []const u8) ?FailOn {
        if (util.eql(s, "none")) return .none;
        if (util.eql(s, "structural")) return .structural;
        if (util.eql(s, "policy")) return .policy;
        return null;
    }

    pub fn cliName(self: FailOn) []const u8 {
        return switch (self) {
            .none => "none",
            .structural => "structural",
            .policy => "policy",
        };
    }
};

pub const Options = struct {
    help: bool = false,
    version: bool = false,
    build_info: bool = false,
    quiet: bool = false,
    mode: Mode = .poetry,
    root_dir: []const u8 = ".",
    content_root: []const u8 = "content",
    out_dir: ?[]const u8 = null,
    policy_path: ?[]const u8 = null,
    previous_report_path: ?[]const u8 = null,
    collections: []const []const u8 = &.{},
    format: Format = .all,
    fail_on: FailOn = .structural,
    source_revision: ?[]const u8 = null,
    page_family: identity.PageFamily = .markdown,
    /// Generic mode only: the JSON rule pack.
    rules_path: ?[]const u8 = null,
    /// Generic mode only: an earlier findings.v1.json to compare with.
    previous_findings_path: ?[]const u8 = null,
    /// Generic mode only: also write the noncanonical run-cost.v1.json.
    run_cost: bool = false,
    /// Generic mode only: a `boris scan` document to check conformance with.
    scan_model_path: ?[]const u8 = null,
    /// Whether --format / --fail-on were given explicitly (poetry-only
    /// flags are refused in generic mode even when they name a default).
    format_explicit: bool = false,
    fail_on_explicit: bool = false,
};

pub const ParseError = error{
    UnknownFlag,
    MissingValue,
    InvalidValue,
    UnknownMode,
    /// A flag that the selected mode does not support.
    FlagNotInMode,
    /// --mode=generic without --rules.
    MissingRules,
    OutOfMemory,
};

fn pushCollection(gpa: std.mem.Allocator, options: *Options, value: []const u8) !void {
    var list: std.ArrayList([]const u8) = .empty;
    try list.appendSlice(gpa, options.collections);
    try list.append(gpa, value);
    options.collections = try list.toOwnedSlice(gpa);
}

pub fn parseOptions(gpa: std.mem.Allocator, args: []const []const u8) ParseError!Options {
    var options: Options = .{};
    var index: usize = if (args.len == 0) 0 else 1;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (util.eql(arg, "--help") or util.eql(arg, "-h")) {
            options.help = true;
            break;
        } else if (util.eql(arg, "--version") or util.eql(arg, "-V")) {
            options.version = true;
            break;
        } else if (util.eql(arg, "--build-info")) {
            options.build_info = true;
            break;
        } else if (util.eql(arg, "--textile")) {
            if (options.page_family == .cooklang) return error.InvalidValue;
            options.page_family = .textile;
        } else if (util.eql(arg, "--cooklang")) {
            if (options.page_family == .textile) return error.InvalidValue;
            options.page_family = .cooklang;
        } else if (util.eql(arg, "--run-cost")) {
            options.run_cost = true;
        } else if (util.eql(arg, "--quiet") or util.eql(arg, "-q")) {
            options.quiet = true;
        } else if (std.mem.startsWith(u8, arg, "--mode=")) {
            const value = arg["--mode=".len..];
            if (value.len == 0) return error.MissingValue;
            options.mode = Mode.parse(value) orelse return error.UnknownMode;
        } else if (util.eql(arg, "--mode")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.mode = Mode.parse(args[index]) orelse return error.UnknownMode;
        } else if (std.mem.startsWith(u8, arg, "--root=")) {
            const value = arg["--root=".len..];
            if (value.len == 0) return error.MissingValue;
            options.root_dir = value;
        } else if (util.eql(arg, "--root")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.root_dir = args[index];
        } else if (std.mem.startsWith(u8, arg, "--content-root=")) {
            const value = arg["--content-root=".len..];
            if (value.len == 0) return error.MissingValue;
            options.content_root = value;
        } else if (util.eql(arg, "--content-root")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.content_root = args[index];
        } else if (std.mem.startsWith(u8, arg, "--out=")) {
            const value = arg["--out=".len..];
            if (value.len == 0) return error.MissingValue;
            options.out_dir = value;
        } else if (util.eql(arg, "--out")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.out_dir = args[index];
        } else if (std.mem.startsWith(u8, arg, "--policy=")) {
            const value = arg["--policy=".len..];
            if (value.len == 0) return error.MissingValue;
            options.policy_path = value;
        } else if (util.eql(arg, "--policy")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.policy_path = args[index];
        } else if (std.mem.startsWith(u8, arg, "--previous-report=")) {
            const value = arg["--previous-report=".len..];
            if (value.len == 0) return error.MissingValue;
            options.previous_report_path = value;
        } else if (util.eql(arg, "--previous-report")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.previous_report_path = args[index];
        } else if (std.mem.startsWith(u8, arg, "--collection=")) {
            const value = arg["--collection=".len..];
            if (value.len == 0) return error.MissingValue;
            try pushCollection(gpa, &options, value);
        } else if (util.eql(arg, "--collection")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            try pushCollection(gpa, &options, args[index]);
        } else if (std.mem.startsWith(u8, arg, "--format=")) {
            const value = arg["--format=".len..];
            options.format = Format.parse(value) orelse return error.InvalidValue;
            options.format_explicit = true;
        } else if (util.eql(arg, "--format")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.format = Format.parse(args[index]) orelse return error.InvalidValue;
            options.format_explicit = true;
        } else if (std.mem.startsWith(u8, arg, "--fail-on=")) {
            const value = arg["--fail-on=".len..];
            options.fail_on = FailOn.parse(value) orelse return error.InvalidValue;
            options.fail_on_explicit = true;
        } else if (util.eql(arg, "--fail-on")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.fail_on = FailOn.parse(args[index]) orelse return error.InvalidValue;
            options.fail_on_explicit = true;
        } else if (std.mem.startsWith(u8, arg, "--rules=")) {
            const value = arg["--rules=".len..];
            if (value.len == 0) return error.MissingValue;
            options.rules_path = value;
        } else if (util.eql(arg, "--rules")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.rules_path = args[index];
        } else if (std.mem.startsWith(u8, arg, "--previous-findings=")) {
            const value = arg["--previous-findings=".len..];
            if (value.len == 0) return error.MissingValue;
            options.previous_findings_path = value;
        } else if (util.eql(arg, "--previous-findings")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.previous_findings_path = args[index];
        } else if (std.mem.startsWith(u8, arg, "--scan-model=")) {
            const value = arg["--scan-model=".len..];
            if (value.len == 0) return error.MissingValue;
            options.scan_model_path = value;
        } else if (util.eql(arg, "--scan-model")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.scan_model_path = args[index];
        } else if (std.mem.startsWith(u8, arg, "--revision=")) {
            const value = arg["--revision=".len..];
            if (value.len == 0) return error.MissingValue;
            options.source_revision = value;
        } else if (util.eql(arg, "--revision")) {
            index += 1;
            if (index >= args.len or args[index].len == 0) return error.MissingValue;
            options.source_revision = args[index];
        } else {
            return error.UnknownFlag;
        }
    }
    if (!options.help and !options.version and !options.build_info) try checkModeFlags(&options);
    // Canonicalize the collection filter: deduplicate and sort by unsigned
    // byte order so reversed argument order produces byte-identical reports
    // and filter identity is independent of argument order everywhere the
    // list is compared or rendered.
    if (options.collections.len > 1) {
        const sorted = try gpa.dupe([]const u8, options.collections);
        util.sortStrings(gpa, sorted);
        var out: std.ArrayList([]const u8) = .empty;
        errdefer out.deinit(gpa);
        for (sorted) |c| {
            if (out.items.len == 0 or !util.eql(out.items[out.items.len - 1], c)) {
                try out.append(gpa, c);
            }
        }
        options.collections = try out.toOwnedSlice(gpa);
    }
    return options;
}

/// Each mode accepts only its own flags, so a generic run can never be
/// mistaken for a poetry run with ignored arguments (or the reverse).
fn checkModeFlags(options: *const Options) ParseError!void {
    switch (options.mode) {
        .poetry => if (options.rules_path != null or options.previous_findings_path != null or options.run_cost or options.scan_model_path != null) return error.FlagNotInMode,
        .generic => {
            if (options.policy_path != null or options.previous_report_path != null or options.collections.len > 0 or
                options.format_explicit or options.fail_on_explicit or options.page_family != .markdown) return error.FlagNotInMode;
            if (options.rules_path == null) return error.MissingRules;
        },
    }
}

pub const help_text =
    \\boris-content-audit — standalone deterministic source-content audit tool.
    \\
    \\Usage:
    \\  boris-content-audit --mode=poetry --root=DIR --content-root=content --out=DIR [options]
    \\  boris-content-audit --mode=generic --rules=FILE --root=DIR --content-root=content --out=DIR
    \\
    \\Flags:
    \\  --mode=poetry|generic         Audit mode (default poetry). generic runs a JSON rule
    \\                                pack and writes findings.v1.json; it accepts only
    \\                                --rules, --root, --content-root, --out, --revision,
    \\                                --previous-findings, --run-cost, --scan-model, and
    \\                                --quiet.
    \\  --rules=FILE                  Rule pack (generic mode only, required there).
    \\  --previous-findings=FILE      Generic mode: an earlier findings.v1.json (revision 5
    \\                                or later, same content root and pack id). Also writes
    \\                                baseline.v1.json with factual comparison classes.
    \\  --scan-model=FILE             Generic mode: optional `boris scan` JSON
    \\                                (boris-source-model/1.0.0) for the same content root.
    \\                                Also writes scan-conformance.v1.json. Boris is never run.
    \\  --run-cost                    Generic mode: also write run-cost.v1.json, the
    \\                                noncanonical timings of this run (never byte-stable).
    \\  --root=DIR                    Project root (default "."). Never mutated.
    \\  --content-root=RELATIVE_DIR   Content root relative to --root (default "content").
    \\  --textile                     Audit lowercase .textile pages instead of .md/.mdx.
    \\  --cooklang                    Audit lowercase .cook pages instead of .md/.mdx.
    \\                                Mutually exclusive with --textile.
    \\  --out=DIR                     Output directory (required). Tool-owned, atomic,
    \\                                never inside the content root. A symlink in any
    \\                                existing --root/--out component is refused (exit 3);
    \\                                on macOS use /private/tmp rather than /tmp.
    \\  --policy=FILE                 Optional versioned JSON policy defining editorial
    \\                                expectations (eligible/poetry collections, placeholder
    \\                                signatures, density bands, exact mappings).
    \\  --previous-report=FILE        Optional earlier schema-v1 report.json for delta comparison.
    \\  --collection=NAME             Repeatable filter restricting coverage/records.
    \\  --format=json|markdown|md|html|all  Report formats to emit (default all).
    \\  -q, --quiet                   Suppress the summary line.
    \\  --fail-on=none|structural|policy  Failure class that makes exit code 1
    \\                                (default structural).
    \\  --revision=STRING             Optional explicit source revision (never host-derived).
    \\  -h, --help                    Show this help.
    \\  -V, --version                 Print the audit-tool id and exit.
    \\  --build-info                  Print one JSON provenance line and exit.
    \\
    \\Every --flag=value option also accepts --flag value. Arguments are parsed left
    \\to right: the first usage error exits 2, and -h/--help, -V/--version, or
    \\--build-info stops parsing and ignores later arguments.
    \\
    \\Exit codes:
    \\  0  audit completed, no selected failure class triggered
    \\  1  findings selected by --fail-on were present
    \\  2  usage error
    \\  3  I/O or output-ownership error
    \\  4  missing/unreadable or malformed policy/previous-report/rule-pack/
    \\     previous-findings/scan-model input
    \\     (malformed source files are findings and can trigger exit 1)
    \\
    \\Examples:
    \\  zig build run -- \
    \\    --mode=poetry --root=/path/to/project --content-root=content \
    \\    --policy=/path/to/policy.json --out=./poetry-audit
    \\
;
