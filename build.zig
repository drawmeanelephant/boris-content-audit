const std = @import("std");

/// Standalone deterministic source-content audit tool (`boris-content-audit`).
///
/// This repository is the tool's home: it has no Boris build dependency and
/// never imports product modules. The closed frontmatter and identity grammar
/// it validates is referenced by Boris release tag in the README, never copied.
/// The tool parses a small bounded frontmatter grammar of its own
/// (documented in `docs/poetry-shapes.md` and the README).
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Build provenance: auto-detect the VCS revision when building from a
    // checkout, or pin it explicitly with `-Dvcs-revision=<token>` when
    // packaging. Empty means the revision is unknown (for example a tarball
    // build). A dirty worktree appends `.dirty`.
    const explicit_vcs_revision = b.option(
        []const u8,
        "vcs-revision",
        "VCS revision token baked into the binary (default: auto-detect from git)",
    );
    const vcs_revision = explicit_vcs_revision orelse blk: {
        // Git state is external, mutable configuration input. Without this,
        // Zig 0.17 may reuse a cached configuration bearing a prior commit's
        // provenance. Explicit package revisions are pure user input and do
        // not need to poison the cache.
        b.graph.poisonCache();
        break :blk detectVcsRevision(b);
    };
    const build_info = b.addOptions();
    build_info.addOption([]const u8, "vcs_revision", vcs_revision);

    const root_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    root_mod.addOptions("build_info", build_info);

    const exe = b.addExecutable(.{
        .name = "boris-content-audit",
        .root_module = root_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run boris-content-audit");
    run_step.dependOn(&run_cmd.step);

    const unit_tests = b.addTest(.{
        .root_module = root_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    // Tests open fixtures/ relative to this package directory.
    run_unit_tests.setCwd(b.path("."));
    run_unit_tests.step.dependOn(b.getInstallStep());

    const test_step = b.step("test", "Run boris-content-audit unit + fixture tests");
    test_step.dependOn(&run_unit_tests.step);
}

/// Best-effort VCS revision detection for build provenance. Any failure (no
/// git, not a repository, or unusual plumbing) yields an empty token so a
/// source tarball simply carries no revision.
fn detectVcsRevision(b: *std.Build) []const u8 {
    const argv = [_][]const u8{ "git", "rev-parse", "--short", "HEAD" };
    var code: u8 = 0;
    const raw = b.runAllowFail(&argv, &code, .ignore) catch return "";
    const trimmed = std.mem.trim(u8, raw, " \n\r\t");
    if (trimmed.len == 0) return "";
    const dirty_argv = [_][]const u8{ "git", "status", "--porcelain" };
    const dirty = b.runAllowFail(&dirty_argv, &code, .ignore) catch "";
    if (std.mem.trim(u8, dirty, " \n\r\t").len > 0) {
        return std.fmt.allocPrint(b.allocator, "{s}.dirty", .{trimmed}) catch trimmed;
    }
    return trimmed;
}
