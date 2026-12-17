const std = @import("std");
const config = @import("config.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const max_failed_attempts: usize = 8;
pub const rate_limit_window_sec: i64 = 5 * 60; // 5 minutes
const max_tracked_keys: usize = 4096;

/// Constant-time password verification comparing SHA-256(submitted) with expected digest.
pub fn verifyPassword(submitted: []const u8, expected_sha256: [32]u8) bool {
    var digest: [32]u8 = undefined;
    Sha256.hash(submitted, &digest, .{});
    return std.crypto.timing_safe.eql([32]u8, digest, expected_sha256);
}

/// Computes cookie name `zvnc_<route_name>` into `buf`.
pub fn cookieName(route_name: []const u8, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "zvnc_{s}", .{route_name});
}

fn computeRouteMac(secret: []const u8, route_name: []const u8, exp_str: []const u8) [32]u8 {
    var ctx = HmacSha256.init(secret);
    ctx.update(route_name);
    ctx.update(":");
    ctx.update(exp_str);
    var mac: [32]u8 = undefined;
    ctx.final(&mac);
    return mac;
}

/// Signs cookie value as `<exp_unix>.<hmac_sha256_hex>`.
pub fn signCookieValue(
    allocator: std.mem.Allocator,
    secret: []const u8,
    route_name: []const u8,
    exp_unix: i64,
) ![]u8 {
    var exp_buf: [32]u8 = undefined;
    const exp_str = try std.fmt.bufPrint(&exp_buf, "{d}", .{exp_unix});
    const mac = computeRouteMac(secret, route_name, exp_str);
    const hex_mac = std.fmt.bytesToHex(mac, .lower);
    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ exp_str, hex_mac });
}

/// Verifies a signed cookie value `<exp_unix>.<hmac_sha256_hex>` for `route_name` at `now_unix`.
pub fn verifyCookieValue(
    secret: []const u8,
    route_name: []const u8,
    cookie_val: []const u8,
    now_unix: i64,
) bool {
    const dot = std.mem.indexOfScalar(u8, cookie_val, '.') orelse return false;
    const exp_str = cookie_val[0..dot];
    const sig_hex = cookie_val[dot + 1 ..];

    if (exp_str.len == 0 or sig_hex.len != 64) return false;
    // Reject extra dots or non-lowercase hex
    for (sig_hex) |c| {
        const is_lower_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_lower_hex) return false;
    }

    const exp_unix = std.fmt.parseInt(i64, exp_str, 10) catch return false;
    if (exp_unix <= now_unix) return false;

    var provided_mac: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&provided_mac, sig_hex) catch return false;

    const expected_mac = computeRouteMac(secret, route_name, exp_str);
    return std.crypto.timing_safe.eql([32]u8, expected_mac, provided_mac);
}

/// Extracts the value for `target_name` from an HTTP `Cookie` header.
pub fn extractCookie(cookie_header: []const u8, target_name: []const u8) ?[]const u8 {
    var parts = std.mem.splitScalar(u8, cookie_header, ';');
    while (parts.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, trimmed, '=') orelse continue;
        const name = std.mem.trim(u8, trimmed[0..eq], " \t");
        if (std.mem.eql(u8, name, target_name)) {
            return std.mem.trim(u8, trimmed[eq + 1 ..], " \t");
        }
    }
    return null;
}

/// Formats the `Set-Cookie` header value for an authenticated route session.
pub fn formatSetCookie(
    allocator: std.mem.Allocator,
    route: config.RouteConfig,
    cookie_value: []const u8,
    ttl_seconds: u64,
    secure_cookie: bool,
) ![]u8 {
    const secure_part: []const u8 = if (secure_cookie) "; Secure" else "";
    return std.fmt.allocPrint(
        allocator,
        "zvnc_{s}={s}; Path={s}/; HttpOnly; SameSite=Strict; Max-Age={d}{s}",
        .{ route.name, cookie_value, route.path, ttl_seconds, secure_part },
    );
}

/// Formats the `Set-Cookie` header value that clears a route session cookie.
pub fn formatClearCookie(
    allocator: std.mem.Allocator,
    route: config.RouteConfig,
    secure_cookie: bool,
) ![]u8 {
    const secure_part: []const u8 = if (secure_cookie) "; Secure" else "";
    return std.fmt.allocPrint(
        allocator,
        "zvnc_{s}=; Path={s}/; HttpOnly; SameSite=Strict; Max-Age=0{s}",
        .{ route.name, route.path, secure_part },
    );
}

/// Returns the first client IP from `X-Forwarded-For` when present, otherwise `peer_ip`.
pub fn extractClientIp(xff_header: ?[]const u8, peer_ip: []const u8) []const u8 {
    if (xff_header) |xff| {
        var it = std.mem.splitScalar(u8, xff, ',');
        while (it.next()) |seg| {
            const trimmed = std.mem.trim(u8, seg, " \t\r\n");
            if (trimmed.len > 0) return trimmed;
        }
    }
    return peer_ip;
}

/// Decodes a `application/x-www-form-urlencoded` body and extracts the `password` field.
pub fn extractFormPassword(allocator: std.mem.Allocator, body: []const u8) !?[]u8 {
    var pairs = std.mem.splitScalar(u8, body, '&');
    while (pairs.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const raw_key = pair[0..eq];
        const raw_val = pair[eq + 1 ..];

        const key = try urlDecodeForm(allocator, raw_key);
        defer allocator.free(key);

        if (std.mem.eql(u8, key, "password")) {
            return try urlDecodeForm(allocator, raw_val);
        }
    }
    return null;
}

pub fn urlDecodeForm(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);

    var i: usize = 0;
    while (i < input.len) : (i += 1) {
        const c = input[i];
        if (c == '+') {
            try out.append(allocator, ' ');
        } else if (c == '%' and i + 2 < input.len) {
            const hi = hexVal(input[i + 1]);
            const lo = hexVal(input[i + 2]);
            if (hi != null and lo != null) {
                try out.append(allocator, (@as(u8, hi.?) << 4) | @as(u8, lo.?));
                i += 2;
                continue;
            }
            try out.append(allocator, c);
        } else {
            try out.append(allocator, c);
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn hexVal(c: u8) ?u4 {
    if (c >= '0' and c <= '9') return @intCast(c - '0');
    if (c >= 'a' and c <= 'f') return @intCast(c - 'a' + 10);
    if (c >= 'A' and c <= 'F') return @intCast(c - 'A' + 10);
    return null;
}

const AttemptBucket = struct {
    timestamps: [max_failed_attempts]i64 = .{0} ** max_failed_attempts,
    len: usize = 0,

    fn prune(self: *AttemptBucket, now_sec: i64) void {
        const cutoff = now_sec - rate_limit_window_sec;
        var dst: usize = 0;
        for (self.timestamps[0..self.len]) |ts| {
            if (ts > cutoff) {
                self.timestamps[dst] = ts;
                dst += 1;
            }
        }
        self.len = dst;
    }

    fn push(self: *AttemptBucket, now_sec: i64) void {
        self.prune(now_sec);
        if (self.len < max_failed_attempts) {
            self.timestamps[self.len] = now_sec;
            self.len += 1;
        } else {
            // Shift left to retain the newest timestamps
            for (1..max_failed_attempts) |i| {
                self.timestamps[i - 1] = self.timestamps[i];
            }
            self.timestamps[max_failed_attempts - 1] = now_sec;
        }
    }
};

/// Thread-safe brute-force rate limiter keyed by `<client_ip>:<route_name>`.
/// Enforces at most 8 failed login attempts per 5 minutes.
pub const RateLimiter = struct {
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(AttemptBucket) = .empty,

    pub fn init(allocator: std.mem.Allocator) RateLimiter {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RateLimiter) void {
        var it = self.entries.keyIterator();
        while (it.next()) |key_ptr| {
            self.allocator.free(key_ptr.*);
        }
        self.entries.deinit(self.allocator);
    }

    fn makeKeyBuf(client_ip: []const u8, route_name: []const u8, buf: []u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "{s}:{s}", .{ client_ip, route_name });
    }

    pub fn isLimited(
        self: *RateLimiter,
        io: std.Io,
        client_ip: []const u8,
        route_name: []const u8,
        now_sec: i64,
    ) bool {
        var key_buf: [256]u8 = undefined;
        const key = makeKeyBuf(client_ip, route_name, &key_buf) catch return false;

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.entries.getPtr(key)) |bucket| {
            bucket.prune(now_sec);
            return bucket.len >= max_failed_attempts;
        }
        return false;
    }

    pub fn recordFailure(
        self: *RateLimiter,
        io: std.Io,
        client_ip: []const u8,
        route_name: []const u8,
        now_sec: i64,
    ) !bool {
        var key_buf: [256]u8 = undefined;
        const key = makeKeyBuf(client_ip, route_name, &key_buf) catch return false;

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.entries.getPtr(key)) |bucket| {
            bucket.push(now_sec);
            return bucket.len >= max_failed_attempts;
        }

        if (self.entries.count() >= max_tracked_keys) {
            self.evictExpiredLocked(now_sec);
        }

        const owned_key = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned_key);

        var bucket = AttemptBucket{};
        bucket.push(now_sec);
        try self.entries.put(self.allocator, owned_key, bucket);
        return bucket.len >= max_failed_attempts;
    }

    pub fn reset(
        self: *RateLimiter,
        io: std.Io,
        client_ip: []const u8,
        route_name: []const u8,
    ) void {
        var key_buf: [256]u8 = undefined;
        const key = makeKeyBuf(client_ip, route_name, &key_buf) catch return;

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.entries.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    fn evictExpiredLocked(self: *RateLimiter, now_sec: i64) void {
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.entries.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.prune(now_sec);
            if (entry.value_ptr.len == 0) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch break;
            }
        }
        for (to_remove.items) |k| {
            if (self.entries.fetchRemove(k)) |kv| {
                self.allocator.free(kv.key);
            }
        }
    }
};

// ── Tests ────────────────────────────────────────────────────────────────────

test "verifyPassword uses constant-time SHA-256 comparison" {
    var digest: [32]u8 = undefined;
    Sha256.hash("correct-horse-battery", &digest, .{});

    try std.testing.expect(verifyPassword("correct-horse-battery", digest));
    try std.testing.expect(!verifyPassword("wrong-password", digest));
    try std.testing.expect(!verifyPassword("", digest));
}

test "signCookieValue and verifyCookieValue enforce HMAC, route binding, and expiry" {
    const secret = "0123456789abcdef0123456789abcdef";
    const now: i64 = 1_700_000_000;
    const exp: i64 = now + 3600;

    const val = try signCookieValue(std.testing.allocator, secret, "profile1", exp);
    defer std.testing.allocator.free(val);

    // Valid for same route before expiry
    try std.testing.expect(verifyCookieValue(secret, "profile1", val, now));
    try std.testing.expect(verifyCookieValue(secret, "profile1", val, exp - 1));

    // Expired at or past exp
    try std.testing.expect(!verifyCookieValue(secret, "profile1", val, exp));
    try std.testing.expect(!verifyCookieValue(secret, "profile1", val, exp + 10));

    // Different route name must fail (per-route isolation!)
    try std.testing.expect(!verifyCookieValue(secret, "profile2", val, now));

    // Different secret must fail
    try std.testing.expect(!verifyCookieValue("different-secret", "profile1", val, now));

    // Tampered signature must fail
    const tampered = try std.testing.allocator.dupe(u8, val);
    defer std.testing.allocator.free(tampered);
    tampered[tampered.len - 1] = if (tampered[tampered.len - 1] == 'a') 'b' else 'a';
    try std.testing.expect(!verifyCookieValue(secret, "profile1", tampered, now));
}

test "extractCookie and Set-Cookie formatting" {
    const hdr = "foo=bar; zvnc_profile1=1700003600.abcd; zvnc_profile2=other";
    try std.testing.expectEqualStrings("1700003600.abcd", extractCookie(hdr, "zvnc_profile1").?);
    try std.testing.expectEqualStrings("other", extractCookie(hdr, "zvnc_profile2").?);
    try std.testing.expect(extractCookie(hdr, "zvnc_missing") == null);

    const route = config.RouteConfig{
        .name = "profile1",
        .path = "/profile1",
        .unix_socket = "/run/zvnc/profile1.sock",
        .password_sha256 = .{0} ** 32,
        .title = "Profile 1",
    };

    const set_secure = try formatSetCookie(std.testing.allocator, route, "123.abc", 604800, true);
    defer std.testing.allocator.free(set_secure);
    try std.testing.expectEqualStrings(
        "zvnc_profile1=123.abc; Path=/profile1/; HttpOnly; SameSite=Strict; Max-Age=604800; Secure",
        set_secure,
    );

    const set_plain = try formatSetCookie(std.testing.allocator, route, "123.abc", 604800, false);
    defer std.testing.allocator.free(set_plain);
    try std.testing.expectEqualStrings(
        "zvnc_profile1=123.abc; Path=/profile1/; HttpOnly; SameSite=Strict; Max-Age=604800",
        set_plain,
    );

    const cleared = try formatClearCookie(std.testing.allocator, route, true);
    defer std.testing.allocator.free(cleared);
    try std.testing.expectEqualStrings(
        "zvnc_profile1=; Path=/profile1/; HttpOnly; SameSite=Strict; Max-Age=0; Secure",
        cleared,
    );
}

test "extractFormPassword URL-decodes special characters and pluses" {
    const pw = (try extractFormPassword(std.testing.allocator, "foo=1&password=p%40ss+word%21%26%3D&bar=2")).?;
    defer std.testing.allocator.free(pw);
    try std.testing.expectEqualStrings("p@ss word!&=", pw);

    const missing = try extractFormPassword(std.testing.allocator, "user=alice");
    try std.testing.expect(missing == null);
}

test "RateLimiter enforces 8 failures per 5 minutes and isolates by IP and route" {
    const io = std.testing.io;
    var rl = RateLimiter.init(std.testing.allocator);
    defer rl.deinit();

    const t0: i64 = 1_700_000_000;
    try std.testing.expectEqualStrings("203.0.113.5", extractClientIp("203.0.113.5, 10.0.0.1", "127.0.0.1"));
    try std.testing.expectEqualStrings("127.0.0.1", extractClientIp(null, "127.0.0.1"));

    for (0..7) |i| {
        const limited = try rl.recordFailure(io, "203.0.113.5", "profile1", t0 + @as(i64, @intCast(i)));
        try std.testing.expect(!limited);
        try std.testing.expect(!rl.isLimited(io, "203.0.113.5", "profile1", t0 + @as(i64, @intCast(i))));
    }

    // 8th failure reaches limit
    const now_limited = try rl.recordFailure(io, "203.0.113.5", "profile1", t0 + 10);
    try std.testing.expect(now_limited);
    try std.testing.expect(rl.isLimited(io, "203.0.113.5", "profile1", t0 + 20));

    // Other route or other IP is NOT affected
    try std.testing.expect(!rl.isLimited(io, "203.0.113.5", "profile2", t0 + 20));
    try std.testing.expect(!rl.isLimited(io, "198.51.100.7", "profile1", t0 + 20));

    // After 5 minutes (300s), old attempts expire and IP is unblocked
    try std.testing.expect(!rl.isLimited(io, "203.0.113.5", "profile1", t0 + 305));

    // Reset clears entry
    rl.reset(io, "203.0.113.5", "profile1");
    try std.testing.expect(!rl.isLimited(io, "203.0.113.5", "profile1", t0 + 20));
}
