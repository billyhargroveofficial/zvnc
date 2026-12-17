const std = @import("std");
const builtin = @import("builtin");
const zvnc = @import("zvnc");

var shutdown_requested = std.atomic.Value(bool).init(false);

fn handleTerminationSignal(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    shutdown_requested.store(true, .release);
}

fn installSignalHandlers() void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;

    const term_sa: std.posix.Sigaction = .{
        .handler = .{ .handler = handleTerminationSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &term_sa, null);
    std.posix.sigaction(.TERM, &term_sa, null);

    // Ignore SIGPIPE so closed client/VNC sockets return EPIPE instead of killing the daemon.
    const pipe_sa: std.posix.Sigaction = .{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.PIPE, &pipe_sa, null);
}

fn signalWatcherLoop(srv: *zvnc.server.Server, stop_watcher: *std.atomic.Value(bool)) void {
    while (!stop_watcher.load(.acquire)) {
        if (shutdown_requested.load(.acquire)) {
            srv.requestShutdown();
            return;
        }
        srv.io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch return;
    }
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var arg_list: std.ArrayList([]const u8) = .empty;
    defer arg_list.deinit(allocator);

    var it = try init.minimal.args.iterateAllocator(allocator);
    defer it.deinit();
    while (it.next()) |arg| {
        try arg_list.append(allocator, arg);
    }

    var loaded = zvnc.config.loadFromCli(allocator, io, arg_list.items) catch |err| {
        switch (err) {
            error.HelpRequested => {
                writeStdout(io, zvnc.config.usageText());
                return;
            },
            error.VersionRequested => {
                var vbuf: [64]u8 = undefined;
                const vline = std.fmt.bufPrint(&vbuf, "zvnc {s}\n", .{zvnc.version}) catch "zvnc\n";
                writeStdout(io, vline);
                return;
            },
            else => {
                logStderr(io, "zvnc: config error: {s}\n", .{@errorName(err)});
                writeStderr(io, zvnc.config.usageText());
                return err;
            },
        }
    };
    defer loaded.deinit();

    shutdown_requested.store(false, .release);
    installSignalHandlers();

    var srv = zvnc.server.Server.init(allocator, io, loaded.config) catch |err| {
        logStderr(io, "zvnc: failed to bind {s}: {s}\n", .{ loaded.config.listen, @errorName(err) });
        return err;
    };
    defer srv.deinit();

    logStderr(io, "zvnc v{s} listening on http://{s}:{d} (routes={d}, secure_cookie={})\n", .{
        zvnc.version,
        loaded.config.listen_host,
        srv.listenPort(),
        loaded.config.routes.len,
        loaded.config.secure_cookie,
    });
    for (loaded.config.routes) |r| {
        logStderr(io, "  route {s}: {s}/ -> unix:{s}\n", .{ r.name, r.path, r.unix_socket });
    }

    var stop_watcher = std.atomic.Value(bool).init(false);
    const watcher = std.Thread.spawn(.{}, signalWatcherLoop, .{ &srv, &stop_watcher }) catch null;
    defer {
        stop_watcher.store(true, .release);
        if (watcher) |w| w.join();
    }

    try srv.serve();
    logStderr(io, "zvnc: shutdown complete\n", .{});
}

fn writeStdout(io: std.Io, data: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, data) catch {};
}

fn writeStderr(io: std.Io, data: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, data) catch {};
}

fn logStderr(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeStderr(io, msg);
}

test "zvnc version string is non-empty" {
    try std.testing.expect(zvnc.version.len > 0);
}
