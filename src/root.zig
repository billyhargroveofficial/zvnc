const std = @import("std");

pub const config = @import("config.zig");
pub const auth = @import("auth.zig");
pub const ws = @import("ws.zig");
pub const server = @import("server.zig");
pub const version = config.version;

test {
    std.testing.refAllDecls(@This());
}
