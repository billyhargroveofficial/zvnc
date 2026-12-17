const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const version = "0.1.0";

pub const ConfigError = error{
    HelpRequested,
    VersionRequested,
    MissingConfigArg,
    MissingArgument,
    UnknownFlag,
    InvalidToml,
    InvalidListenAddress,
    InvalidTtl,
    InvalidRouteName,
    InvalidRoutePath,
    MissingUnixSocket,
    MissingPassword,
    InvalidPasswordHash,
    DuplicateRouteName,
    DuplicateRoutePath,
    OutOfMemory,
};

pub const RouteConfig = struct {
    name: []const u8,
    path: []const u8,
    unix_socket: []const u8,
    password_sha256: [32]u8,
    title: []const u8,
};

pub const Config = struct {
    listen: []const u8 = "0.0.0.0:16090",
    listen_host: []const u8 = "0.0.0.0",
    listen_port: u16 = 16090,
    session_secret: []const u8 = "",
    session_ttl_hours: u32 = 168,
    secure_cookie: bool = true,
    novnc_dir: []const u8 = "/usr/share/novnc",
    routes: []const RouteConfig = &.{},
};

pub const LoadedConfig = struct {
    arena: std.heap.ArenaAllocator,
    config: Config,

    pub fn deinit(self: *LoadedConfig) void {
        self.arena.deinit();
    }
};

pub fn usageText() []const u8 {
    return
        \\zvnc — WebSocket-to-Unix-socket RFB (VNC) gateway
        \\
        \\Usage: zvnc --config <path/to/zvnc.toml>
        \\
        \\Options:
        \\  --config, -c <path>   Path to TOML configuration file (required)
        \\  --help, -h            Show this help message
        \\  --version, -v         Show version
        \\
    ;
}

pub fn parseCliConfigPath(args: []const []const u8) ConfigError![]const u8 {
    const cli_args = if (args.len > 0 and !std.mem.startsWith(u8, args[0], "-"))
        args[1..]
    else
        args;

    var config_path: ?[]const u8 = null;
    var i: usize = 0;
    while (i < cli_args.len) : (i += 1) {
        const arg = cli_args[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            return error.HelpRequested;
        }
        if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) {
            return error.VersionRequested;
        }
        if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            if (i + 1 >= cli_args.len) return error.MissingArgument;
            i += 1;
            config_path = cli_args[i];
        } else if (std.mem.startsWith(u8, arg, "--config=")) {
            config_path = arg["--config=".len..];
            if (config_path.?.len == 0) return error.MissingArgument;
        } else {
            return error.UnknownFlag;
        }
    }

    return config_path orelse error.MissingConfigArg;
}

pub fn loadFromCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
) !LoadedConfig {
    const path = try parseCliConfigPath(args);
    return loadFromFile(allocator, io, path);
}

pub fn loadFromFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
) !LoadedConfig {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();

    const content = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(2 * 1024 * 1024));
    const cfg = try parseToml(a, io, content);
    return .{
        .arena = arena,
        .config = cfg,
    };
}

pub fn loadFromString(
    allocator: std.mem.Allocator,
    io: std.Io,
    toml_text: []const u8,
) !LoadedConfig {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();

    const cfg = try parseToml(a, io, toml_text);
    return .{
        .arena = arena,
        .config = cfg,
    };
}

const RawRoute = struct {
    name: []const u8 = "",
    path: []const u8 = "",
    unix_socket: []const u8 = "",
    password_sha256: []const u8 = "",
    password: []const u8 = "",
    title: []const u8 = "",
};

fn parseToml(a: std.mem.Allocator, io: std.Io, content: []const u8) !Config {
    var cfg = Config{};
    var raw_routes: std.ArrayList(RawRoute) = .empty;
    defer raw_routes.deinit(a);

    var in_route = false;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, stripInlineComment(raw_line), " \t\r");
        if (line.len == 0) continue;

        if (std.mem.startsWith(u8, line, "[[") and std.mem.endsWith(u8, line, "]]")) {
            const table = std.mem.trim(u8, line[2 .. line.len - 2], " \t");
            if (std.mem.eql(u8, table, "routes")) {
                try raw_routes.append(a, .{});
                in_route = true;
                continue;
            }
            return error.InvalidToml;
        }

        if (line[0] == '[') {
            // Unknown table header
            return error.InvalidToml;
        }

        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidToml;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const val = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (key.len == 0 or val.len == 0) return error.InvalidToml;

        if (!in_route) {
            if (std.mem.eql(u8, key, "listen")) {
                cfg.listen = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "session_secret")) {
                cfg.session_secret = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "session_ttl_hours")) {
                cfg.session_ttl_hours = std.fmt.parseInt(u32, val, 10) catch return error.InvalidTtl;
            } else if (std.mem.eql(u8, key, "secure_cookie")) {
                cfg.secure_cookie = parseTomlBool(val) orelse return error.InvalidToml;
            } else if (std.mem.eql(u8, key, "novnc_dir")) {
                cfg.novnc_dir = try parseTomlString(a, val);
            } else {
                return error.InvalidToml;
            }
        } else {
            const cur = &raw_routes.items[raw_routes.items.len - 1];
            if (std.mem.eql(u8, key, "name")) {
                cur.name = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "path")) {
                cur.path = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "unix_socket")) {
                cur.unix_socket = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "password_sha256")) {
                cur.password_sha256 = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "password")) {
                cur.password = try parseTomlString(a, val);
            } else if (std.mem.eql(u8, key, "title")) {
                cur.title = try parseTomlString(a, val);
            } else {
                return error.InvalidToml;
            }
        }
    }

    // Validate top-level fields
    const hp = try parseHostPort(a, cfg.listen);
    cfg.listen_host = hp.host;
    cfg.listen_port = hp.port;

    if (cfg.session_ttl_hours == 0) return error.InvalidTtl;

    if (cfg.session_secret.len == 0) {
        const rand_buf = try a.alloc(u8, 32);
        io.random(rand_buf);
        cfg.session_secret = rand_buf;
    }

    // Validate and finalize routes
    var routes = try a.alloc(RouteConfig, raw_routes.items.len);
    for (raw_routes.items, 0..) |rr, idx| {
        if (!isValidRouteName(rr.name)) return error.InvalidRouteName;

        const norm_path = try normalizeRoutePath(a, rr.path);
        if (std.mem.eql(u8, norm_path, "/health")) return error.InvalidRoutePath;

        const sock = std.mem.trim(u8, rr.unix_socket, " \t\r\n");
        if (sock.len == 0) return error.MissingUnixSocket;

        const pw_hash = try resolvePasswordHash(rr.password_sha256, rr.password);

        const title = if (rr.title.len > 0) rr.title else rr.name;

        // Duplicate checks
        for (routes[0..idx]) |prev| {
            if (std.mem.eql(u8, prev.name, rr.name)) return error.DuplicateRouteName;
            if (std.mem.eql(u8, prev.path, norm_path)) return error.DuplicateRoutePath;
        }

        routes[idx] = .{
            .name = rr.name,
            .path = norm_path,
            .unix_socket = sock,
            .password_sha256 = pw_hash,
            .title = title,
        };
    }

    cfg.routes = routes;
    return cfg;
}

fn resolvePasswordHash(hash_hex: []const u8, plaintext: []const u8) ConfigError![32]u8 {
    var digest: [32]u8 = undefined;
    if (hash_hex.len > 0) {
        if (hash_hex.len != 64) return error.InvalidPasswordHash;
        for (hash_hex) |c| {
            const is_lower_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
            if (!is_lower_hex) return error.InvalidPasswordHash;
        }
        _ = std.fmt.hexToBytes(&digest, hash_hex) catch return error.InvalidPasswordHash;
        return digest;
    }
    if (plaintext.len > 0) {
        Sha256.hash(plaintext, &digest, .{});
        return digest;
    }
    return error.MissingPassword;
}

pub fn isValidRouteName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn normalizeRoutePath(a: std.mem.Allocator, raw: []const u8) ConfigError![]const u8 {
    var trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidRoutePath;

    // Strip all trailing slashes
    while (trimmed.len > 0 and trimmed[trimmed.len - 1] == '/') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    // Strip all leading slashes to normalize cleanly to a single leading '/'
    while (trimmed.len > 0 and trimmed[0] == '/') {
        trimmed = trimmed[1..];
    }
    if (trimmed.len == 0) return error.InvalidRoutePath;

    // Disallow query/fragment/whitespace/backslash/control/traversal
    if (std.mem.indexOf(u8, trimmed, "..") != null) return error.InvalidRoutePath;
    for (trimmed) |c| {
        if (c <= 0x20 or c >= 0x7f or c == '?' or c == '#' or c == '\\') {
            return error.InvalidRoutePath;
        }
    }

    const out = try a.alloc(u8, 1 + trimmed.len);
    out[0] = '/';
    @memcpy(out[1..], trimmed);
    return out;
}

pub const HostPort = struct {
    host: []const u8,
    port: u16,
};

pub fn parseHostPort(a: std.mem.Allocator, raw: []const u8) ConfigError!HostPort {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidListenAddress;

    var host: []const u8 = undefined;
    var port_str: []const u8 = undefined;

    if (s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return error.InvalidListenAddress;
        host = s[1..close];
        if (close + 1 >= s.len or s[close + 1] != ':') return error.InvalidListenAddress;
        port_str = s[close + 2 ..];
    } else {
        const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.InvalidListenAddress;
        host = s[0..colon];
        port_str = s[colon + 1 ..];
    }

    if (host.len == 0 or port_str.len == 0) return error.InvalidListenAddress;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidListenAddress;
    if (port == 0) return error.InvalidListenAddress;

    return .{
        .host = try a.dupe(u8, host),
        .port = port,
    };
}

fn stripInlineComment(line: []const u8) []const u8 {
    var in_double = false;
    var in_single = false;
    var escaped = false;

    for (line, 0..) |c, i| {
        if (in_double) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_double = false;
            }
        } else if (in_single) {
            if (c == '\'') in_single = false;
        } else {
            if (c == '"') {
                in_double = true;
            } else if (c == '\'') {
                in_single = true;
            } else if (c == '#') {
                return line[0..i];
            }
        }
    }
    return line;
}

fn parseTomlBool(val: []const u8) ?bool {
    if (std.mem.eql(u8, val, "true")) return true;
    if (std.mem.eql(u8, val, "false")) return false;
    return null;
}

fn parseTomlString(a: std.mem.Allocator, val: []const u8) ConfigError![]const u8 {
    if (val.len < 2) return error.InvalidToml;

    // Single-quoted literal string
    if (val[0] == '\'' and val[val.len - 1] == '\'') {
        return try a.dupe(u8, val[1 .. val.len - 1]);
    }

    // Double-quoted basic string with escapes
    if (val[0] == '"' and val[val.len - 1] == '"') {
        const inner = val[1 .. val.len - 1];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);

        var i: usize = 0;
        while (i < inner.len) : (i += 1) {
            const c = inner[i];
            if (c == '\\') {
                if (i + 1 >= inner.len) return error.InvalidToml;
                i += 1;
                const next = inner[i];
                switch (next) {
                    '"' => try out.append(a, '"'),
                    '\\' => try out.append(a, '\\'),
                    'n' => try out.append(a, '\n'),
                    'r' => try out.append(a, '\r'),
                    't' => try out.append(a, '\t'),
                    else => return error.InvalidToml,
                }
            } else if (c == '"') {
                return error.InvalidToml;
            } else {
                try out.append(a, c);
            }
        }
        return try out.toOwnedSlice(a);
    }

    return error.InvalidToml;
}

// ── Tests ────────────────────────────────────────────────────────────────────

test "parseCliConfigPath handles flags, help, version, and errors" {
    try std.testing.expectEqualStrings(
        "/etc/zvnc/zvnc.toml",
        try parseCliConfigPath(&.{ "zvnc", "--config", "/etc/zvnc/zvnc.toml" }),
    );
    try std.testing.expectEqualStrings(
        "zvnc.toml",
        try parseCliConfigPath(&.{ "zvnc", "-c", "zvnc.toml" }),
    );
    try std.testing.expectEqualStrings(
        "local.toml",
        try parseCliConfigPath(&.{ "zvnc", "--config=local.toml" }),
    );
    try std.testing.expectError(error.HelpRequested, parseCliConfigPath(&.{ "zvnc", "--help" }));
    try std.testing.expectError(error.VersionRequested, parseCliConfigPath(&.{ "zvnc", "--version" }));
    try std.testing.expectError(error.MissingConfigArg, parseCliConfigPath(&.{"zvnc"}));
    try std.testing.expectError(error.MissingArgument, parseCliConfigPath(&.{ "zvnc", "--config" }));
    try std.testing.expectError(error.UnknownFlag, parseCliConfigPath(&.{ "zvnc", "--bogus" }));
}

test "loadFromString parses valid TOML with defaults, auto secret, path normalization, and both password modes" {
    const io = std.testing.io;
    const toml =
        \\# Example zvnc config
        \\listen = "127.0.0.1:16090"
        \\session_secret = "" # auto-generate
        \\session_ttl_hours = 24
        \\secure_cookie = false
        \\novnc_dir = "/usr/share/novnc"
        \\
        \\[[routes]]
        \\name = "profile1"
        \\path = "profile1/" # normalized to /profile1
        \\unix_socket = "/run/zvnc/profile1.sock"
        \\password = "s3cr3t#hash"
        \\title = "Profile 1 Browser"
        \\
        \\[[routes]]
        \\name = "profile2"
        \\path = "/profile2/"
        \\unix_socket = "/run/zvnc/profile2.sock"
        \\password_sha256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        \\
    ;

    var loaded = try loadFromString(std.testing.allocator, io, toml);
    defer loaded.deinit();

    const cfg = loaded.config;
    try std.testing.expectEqualStrings("127.0.0.1", cfg.listen_host);
    try std.testing.expectEqual(@as(u16, 16090), cfg.listen_port);
    try std.testing.expectEqual(@as(usize, 32), cfg.session_secret.len);
    try std.testing.expectEqual(@as(u32, 24), cfg.session_ttl_hours);
    try std.testing.expect(!cfg.secure_cookie);
    try std.testing.expectEqualStrings("/usr/share/novnc", cfg.novnc_dir);
    try std.testing.expectEqual(@as(usize, 2), cfg.routes.len);

    // Route 1: plaintext password hashed at load time (preserving '#' inside quotes)
    try std.testing.expectEqualStrings("profile1", cfg.routes[0].name);
    try std.testing.expectEqualStrings("/profile1", cfg.routes[0].path);
    try std.testing.expectEqualStrings("/run/zvnc/profile1.sock", cfg.routes[0].unix_socket);
    try std.testing.expectEqualStrings("Profile 1 Browser", cfg.routes[0].title);
    var expected_p1: [32]u8 = undefined;
    Sha256.hash("s3cr3t#hash", &expected_p1, .{});
    try std.testing.expectEqualSlices(u8, &expected_p1, &cfg.routes[0].password_sha256);

    // Route 2: sha256("hello"), default title falls back to name
    try std.testing.expectEqualStrings("profile2", cfg.routes[1].name);
    try std.testing.expectEqualStrings("/profile2", cfg.routes[1].path);
    try std.testing.expectEqualStrings("profile2", cfg.routes[1].title);
    var expected_hello: [32]u8 = undefined;
    Sha256.hash("hello", &expected_hello, .{});
    try std.testing.expectEqualSlices(u8, &expected_hello, &cfg.routes[1].password_sha256);
}

test "loadFromString validates missing fields, bad hashes, and duplicates" {
    const io = std.testing.io;

    // Missing password
    try std.testing.expectError(error.MissingPassword, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/p1"
        \\unix_socket = "/run/zvnc/p1.sock"
    ));

    // Invalid sha256 length
    try std.testing.expectError(error.InvalidPasswordHash, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/p1"
        \\unix_socket = "/run/zvnc/p1.sock"
        \\password_sha256 = "abcd"
    ));

    // Uppercase sha256 rejected (must be lowercase hex)
    try std.testing.expectError(error.InvalidPasswordHash, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/p1"
        \\unix_socket = "/run/zvnc/p1.sock"
        \\password_sha256 = "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"
    ));

    // Missing unix_socket
    try std.testing.expectError(error.MissingUnixSocket, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/p1"
        \\password = "pass"
    ));

    // Invalid route path (root / or traversal)
    try std.testing.expectError(error.InvalidRoutePath, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/"
        \\unix_socket = "/run/zvnc/p1.sock"
        \\password = "pass"
    ));

    // Duplicate route path
    try std.testing.expectError(error.DuplicateRoutePath, loadFromString(std.testing.allocator, io,
        \\[[routes]]
        \\name = "p1"
        \\path = "/shared"
        \\unix_socket = "/run/zvnc/p1.sock"
        \\password = "pass1"
        \\
        \\[[routes]]
        \\name = "p2"
        \\path = "/shared/"
        \\unix_socket = "/run/zvnc/p2.sock"
        \\password = "pass2"
    ));

    // IPv6 listen address parses cleanly
    var v6 = try loadFromString(std.testing.allocator, io,
        \\listen = "[::1]:16091"
        \\[[routes]]
        \\name = "p1"
        \\path = "/p1"
        \\unix_socket = "/run/zvnc/p1.sock"
        \\password = "pass"
    );
    defer v6.deinit();
    try std.testing.expectEqualStrings("::1", v6.config.listen_host);
    try std.testing.expectEqual(@as(u16, 16091), v6.config.listen_port);
}
