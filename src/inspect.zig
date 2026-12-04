//! Shallow Markdown source inspection over original bytes.
//!
//! `BlockKind` is the closed block vocabulary shared by inspection and rule
//! pack scopes. Inspection never renders and never builds an AST.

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
