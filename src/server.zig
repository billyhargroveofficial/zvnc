const std = @import("std");
const builtin = @import("builtin");
const config = @import("config.zig");
const auth = @import("auth.zig");
const ws = @import("ws.zig");

const ui_html_template = @embedFile("ui.html");
const login_html_template = @embedFile("login.html");

const max_http_header_bytes: usize = 16 * 1024;
const max_http_body_bytes: usize = 64 * 1024;
const max_static_file_bytes: usize = 16 * 1024 * 1024;
const http_recv_timeout_sec: u32 = 15;
const http_send_timeout_sec: u32 = 15;

const security_headers =
    "X-Robots-Tag: noindex, nofollow\r\n" ++
    "X-Content-Type-Options: nosniff\r\n" ++
    "Referrer-Policy: no-referrer\r\n" ++
    "Cache-Control: no-store\r\n";

pub const Server = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: config.Config,
    rate_limiter: auth.RateLimiter,
    tcp_server: std.Io.net.Server,
    shutdown: std.atomic.Value(bool) = .init(false),
    active_conns: std.atomic.Value(usize) = .init(0),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, cfg: config.Config) !Server {
        const addr = resolveListenAddress(io, cfg.listen_host, cfg.listen_port) catch return error.InvalidListenAddress;
        return initAtAddress(allocator, io, cfg, addr);
    }

    pub fn initAtAddress(
        allocator: std.mem.Allocator,
        io: std.Io,
        cfg: config.Config,
        addr: std.Io.net.IpAddress,
    ) !Server {
        const tcp_server = try addr.listen(io, .{ .reuse_address = true });
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = cfg,
            .rate_limiter = auth.RateLimiter.init(allocator),
            .tcp_server = tcp_server,
        };
    }

    pub fn deinit(self: *Server) void {
        self.waitActiveConns();
        self.tcp_server.deinit(self.io);
        self.rate_limiter.deinit();
    }

    pub fn listenPort(self: *const Server) u16 {
        return self.tcp_server.socket.address.getPort();
    }

    pub fn requestShutdown(self: *Server) void {
        self.shutdown.store(true, .release);
        // Unblock accept() cleanly by opening a local wake connection when listening on IPv4/IPv6.
        const port = self.listenPort();
        const wake_addr = switch (self.tcp_server.socket.address) {
            .ip4 => std.Io.net.IpAddress.parseIp4("127.0.0.1", port) catch return,
            .ip6 => std.Io.net.IpAddress.parseIp6("::1", port) catch return,
        };
        if (wake_addr.connect(self.io, .{ .mode = .stream })) |s| {
            s.close(self.io);
        } else |_| {}
    }

    pub fn waitActiveConns(self: *Server) void {
        var waited: usize = 0;
        while (self.active_conns.load(.acquire) > 0 and waited < 500) : (waited += 1) {
            self.io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
        }
    }

    /// Blocking accept loop. Spawns a detached worker thread per accepted TCP connection.
    pub fn serve(self: *Server) !void {
        while (!self.shutdown.load(.acquire)) {
            const stream = self.tcp_server.accept(self.io) catch |err| {
                if (self.shutdown.load(.acquire)) return;
                switch (err) {
                    error.ConnectionAborted => continue,
                    error.Canceled => return,
                    else => {
                        self.io.sleep(std.Io.Duration.fromMilliseconds(20), .awake) catch {};
                        continue;
                    },
                }
            };

            if (self.shutdown.load(.acquire)) {
                stream.close(self.io);
                return;
            }

            _ = self.active_conns.fetchAdd(1, .acq_rel);
            const thread = std.Thread.spawn(.{}, workerEntry, .{ self, stream }) catch {
                _ = self.active_conns.fetchSub(1, .acq_rel);
                stream.close(self.io);
                continue;
            };
            thread.detach();
        }
    }

    fn workerEntry(self: *Server, stream: std.Io.net.Stream) void {
        defer {
            stream.close(self.io);
            _ = self.active_conns.fetchSub(1, .acq_rel);
        }
        self.handleConnection(stream);
    }

    fn handleConnection(self: *Server, stream: std.Io.net.Stream) void {
        setHttpSocketTimeouts(stream);

        var req_buf: [max_http_header_bytes]u8 = undefined;
        var total_read: usize = 0;
        var header_end: ?usize = null;

        while (total_read < req_buf.len) {
            var reader = stream.reader(self.io, &.{});
            var vec = [_][]u8{req_buf[total_read..]};
            const n = reader.interface.readVec(&vec) catch return;
            if (n == 0) return;
            total_read += n;

            if (std.mem.indexOf(u8, req_buf[0..total_read], "\r\n\r\n")) |idx| {
                header_end = idx;
                break;
            }
        }

        const hdr_end = header_end orelse {
            sendSimpleResponse(self.io, stream, "431 Request Header Fields Too Large", "text/plain; charset=utf-8", "Headers too large\n");
            return;
        };

        const header_block = req_buf[0..hdr_end];
        const trailing = req_buf[hdr_end + 4 .. total_read];

        const req = parseHttpRequest(header_block) orelse {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Bad request\n");
            return;
        };

        // 1. GET /health
        if (std.mem.eql(u8, req.path, "/health")) {
            if (!std.mem.eql(u8, req.method, "GET") and !std.mem.eql(u8, req.method, "HEAD")) {
                sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                return;
            }
            var jbuf: [128]u8 = undefined;
            const body = std.fmt.bufPrint(&jbuf, "{{\"status\":\"ok\",\"routes\":{d}}}", .{self.cfg.routes.len}) catch return;
            sendResponse(self.io, stream, "200 OK", "application/json; charset=utf-8", "", if (std.mem.eql(u8, req.method, "HEAD")) "" else body, body.len);
            return;
        }

        // 2. Match configured routes
        for (self.cfg.routes) |route| {
            // Exact match without trailing slash -> 308 Permanent Redirect
            if (std.mem.eql(u8, req.path, route.path)) {
                if (!std.mem.eql(u8, req.method, "GET") and !std.mem.eql(u8, req.method, "HEAD")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                var loc_buf: [512]u8 = undefined;
                const extra = std.fmt.bufPrint(&loc_buf, "Location: {s}/\r\n", .{route.path}) catch return;
                sendResponse(self.io, stream, "308 Permanent Redirect", "text/plain; charset=utf-8", extra, "", 0);
                return;
            }

            // Must start with `<route.path>/`
            if (!std.mem.startsWith(u8, req.path, route.path)) continue;
            if (req.path.len <= route.path.len or req.path[route.path.len] != '/') continue;

            const sub = req.path[route.path.len + 1 ..];

            // GET <route.path>/
            if (sub.len == 0) {
                if (!std.mem.eql(u8, req.method, "GET")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                self.handleRouteIndex(stream, route, req);
                return;
            }

            // POST <route.path>/login
            if (std.mem.eql(u8, sub, "login")) {
                if (!std.mem.eql(u8, req.method, "POST")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                self.handleRouteLogin(stream, route, req, trailing);
                return;
            }

            // POST <route.path>/logout
            if (std.mem.eql(u8, sub, "logout")) {
                if (!std.mem.eql(u8, req.method, "POST")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                self.handleRouteLogout(stream, route);
                return;
            }

            // GET <route.path>/ws
            if (std.mem.eql(u8, sub, "ws")) {
                if (!std.mem.eql(u8, req.method, "GET")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                self.handleRouteWs(stream, route, req, trailing);
                return;
            }

            // GET <route.path>/novnc/<relpath>
            if (std.mem.startsWith(u8, sub, "novnc/")) {
                if (!std.mem.eql(u8, req.method, "GET")) {
                    sendSimpleResponse(self.io, stream, "405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed\n");
                    return;
                }
                const relpath = sub["novnc/".len..];
                self.handleRouteNovncStatic(stream, route, req, relpath);
                return;
            }
        }

        sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
    }

    fn isAuthenticated(self: *Server, route: config.RouteConfig, req: HttpRequest) bool {
        const cookie_hdr = req.cookie orelse return false;
        var cname_buf: [80]u8 = undefined;
        const cname = auth.cookieName(route.name, &cname_buf) catch return false;
        const val = auth.extractCookie(cookie_hdr, cname) orelse return false;
        const now_sec = std.Io.Clock.real.now(self.io).toSeconds();
        return auth.verifyCookieValue(self.cfg.session_secret, route.name, val, now_sec);
    }

    fn handleRouteIndex(self: *Server, stream: std.Io.net.Stream, route: config.RouteConfig, req: HttpRequest) void {
        if (self.isAuthenticated(route, req)) {
            const html = renderUiHtml(self.allocator, route) catch {
                sendSimpleResponse(self.io, stream, "500 Internal Server Error", "text/plain; charset=utf-8", "Render error\n");
                return;
            };
            defer self.allocator.free(html);
            sendSimpleResponse(self.io, stream, "200 OK", "text/html; charset=utf-8", html);
        } else {
            const html = renderLoginHtml(self.allocator, route, req.query) catch {
                sendSimpleResponse(self.io, stream, "500 Internal Server Error", "text/plain; charset=utf-8", "Render error\n");
                return;
            };
            defer self.allocator.free(html);
            sendSimpleResponse(self.io, stream, "200 OK", "text/html; charset=utf-8", html);
        }
    }

    fn handleRouteLogin(
        self: *Server,
        stream: std.Io.net.Stream,
        route: config.RouteConfig,
        req: HttpRequest,
        trailing: []const u8,
    ) void {
        var peer_buf: [64]u8 = undefined;
        const peer_ip = formatIpAddress(stream.socket.address, &peer_buf);
        const client_ip = auth.extractClientIp(req.x_forwarded_for, peer_ip);
        const now_sec = std.Io.Clock.real.now(self.io).toSeconds();

        if (self.rate_limiter.isLimited(self.io, client_ip, route.name, now_sec)) {
            sendResponse(
                self.io,
                stream,
                "429 Too Many Requests",
                "text/plain; charset=utf-8",
                "Retry-After: 300\r\n",
                "Too many failed login attempts. Try again later.\n",
                "Too many failed login attempts. Try again later.\n".len,
            );
            return;
        }

        const content_len = req.content_length orelse 0;
        if (content_len > max_http_body_bytes) {
            sendSimpleResponse(self.io, stream, "413 Payload Too Large", "text/plain; charset=utf-8", "Payload too large\n");
            return;
        }

        const body = self.allocator.alloc(u8, content_len) catch {
            sendSimpleResponse(self.io, stream, "500 Internal Server Error", "text/plain; charset=utf-8", "Out of memory\n");
            return;
        };
        defer self.allocator.free(body);

        const initial_take = @min(trailing.len, content_len);
        if (initial_take > 0) {
            @memcpy(body[0..initial_take], trailing[0..initial_take]);
        }
        var filled: usize = initial_take;
        while (filled < content_len) {
            var reader = stream.reader(self.io, &.{});
            var vec = [_][]u8{body[filled..]};
            const n = reader.interface.readVec(&vec) catch {
                sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Incomplete body\n");
                return;
            };
            if (n == 0) {
                sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Incomplete body\n");
                return;
            }
            filled += n;
        }

        const password_opt = auth.extractFormPassword(self.allocator, body) catch {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Invalid form\n");
            return;
        };
        defer if (password_opt) |p| self.allocator.free(p);

        const submitted_pw = password_opt orelse "";
        if (!auth.verifyPassword(submitted_pw, route.password_sha256)) {
            _ = self.rate_limiter.recordFailure(self.io, client_ip, route.name, now_sec) catch {};
            var loc_buf: [512]u8 = undefined;
            const extra = std.fmt.bufPrint(&loc_buf, "Location: {s}/?err=1\r\n", .{route.path}) catch return;
            sendResponse(self.io, stream, "303 See Other", "text/plain; charset=utf-8", extra, "", 0);
            return;
        }

        // Valid login
        self.rate_limiter.reset(self.io, client_ip, route.name);

        const ttl_sec: u64 = @as(u64, self.cfg.session_ttl_hours) * 3600;
        const exp_unix: i64 = now_sec + @as(i64, @intCast(ttl_sec));

        const cookie_val = auth.signCookieValue(self.allocator, self.cfg.session_secret, route.name, exp_unix) catch {
            sendSimpleResponse(self.io, stream, "500 Internal Server Error", "text/plain; charset=utf-8", "Sign error\n");
            return;
        };
        defer self.allocator.free(cookie_val);

        const set_cookie = auth.formatSetCookie(self.allocator, route, cookie_val, ttl_sec, self.cfg.secure_cookie) catch {
            sendSimpleResponse(self.io, stream, "500 Internal Server Error", "text/plain; charset=utf-8", "Cookie error\n");
            return;
        };
        defer self.allocator.free(set_cookie);

        const extra = std.fmt.allocPrint(
            self.allocator,
            "Set-Cookie: {s}\r\nLocation: {s}/\r\n",
            .{ set_cookie, route.path },
        ) catch return;
        defer self.allocator.free(extra);

        sendResponse(self.io, stream, "303 See Other", "text/plain; charset=utf-8", extra, "", 0);
    }

    fn handleRouteLogout(self: *Server, stream: std.Io.net.Stream, route: config.RouteConfig) void {
        const clear_cookie = auth.formatClearCookie(self.allocator, route, self.cfg.secure_cookie) catch return;
        defer self.allocator.free(clear_cookie);

        const extra = std.fmt.allocPrint(
            self.allocator,
            "Set-Cookie: {s}\r\nLocation: {s}/\r\n",
            .{ clear_cookie, route.path },
        ) catch return;
        defer self.allocator.free(extra);

        sendResponse(self.io, stream, "303 See Other", "text/plain; charset=utf-8", extra, "", 0);
    }

    fn handleRouteNovncStatic(
        self: *Server,
        stream: std.Io.net.Stream,
        route: config.RouteConfig,
        req: HttpRequest,
        raw_relpath: []const u8,
    ) void {
        if (!self.isAuthenticated(route, req)) {
            sendSimpleResponse(self.io, stream, "401 Unauthorized", "text/plain; charset=utf-8", "Unauthorized\n");
            return;
        }

        if (!isSafeRelPath(raw_relpath)) {
            sendSimpleResponse(self.io, stream, "403 Forbidden", "text/plain; charset=utf-8", "Forbidden\n");
            return;
        }

        const decoded_rel = percentDecodePath(self.allocator, raw_relpath) catch {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Bad path\n");
            return;
        };
        defer self.allocator.free(decoded_rel);

        if (!isSafeRelPath(decoded_rel)) {
            sendSimpleResponse(self.io, stream, "403 Forbidden", "text/plain; charset=utf-8", "Forbidden\n");
            return;
        }

        // Verify base novnc_dir realpath and ensure target stays strictly inside it
        const base_real = std.Io.Dir.cwd().realPathFileAlloc(self.io, self.cfg.novnc_dir, self.allocator) catch {
            sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
            return;
        };
        defer self.allocator.free(base_real);

        const joined = std.fs.path.join(self.allocator, &.{ base_real, decoded_rel }) catch return;
        defer self.allocator.free(joined);

        const target_real = std.Io.Dir.cwd().realPathFileAlloc(self.io, joined, self.allocator) catch {
            sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
            return;
        };
        defer self.allocator.free(target_real);

        if (!isInsideBaseDir(base_real, target_real)) {
            sendSimpleResponse(self.io, stream, "403 Forbidden", "text/plain; charset=utf-8", "Forbidden\n");
            return;
        }

        const st = std.Io.Dir.cwd().statFile(self.io, target_real, .{}) catch {
            sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
            return;
        };
        if (st.kind != .file) {
            sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
            return;
        }

        const data = std.Io.Dir.cwd().readFileAlloc(self.io, target_real, self.allocator, .limited(max_static_file_bytes)) catch {
            sendSimpleResponse(self.io, stream, "404 Not Found", "text/plain; charset=utf-8", "Not found\n");
            return;
        };
        defer self.allocator.free(data);

        const mime = mimeTypeForPath(decoded_rel);
        sendSimpleResponse(self.io, stream, "200 OK", mime, data);
    }

    fn handleRouteWs(
        self: *Server,
        stream: std.Io.net.Stream,
        route: config.RouteConfig,
        req: HttpRequest,
        trailing: []const u8,
    ) void {
        if (!self.isAuthenticated(route, req)) {
            sendSimpleResponse(self.io, stream, "401 Unauthorized", "text/plain; charset=utf-8", "Unauthorized\n");
            return;
        }

        // Cross-Site WebSocket Hijacking protection
        if (req.origin) |origin| {
            const expected_host = firstForwardedHost(req.x_forwarded_host) orelse req.host orelse "";
            if (!originMatchesHost(origin, expected_host)) {
                sendSimpleResponse(self.io, stream, "403 Forbidden", "text/plain; charset=utf-8", "Origin mismatch\n");
                return;
            }
        }

        // Validate RFC 6455 upgrade headers
        const upgrade_hdr = req.upgrade orelse {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Missing Upgrade header\n");
            return;
        };
        const conn_hdr = req.connection orelse {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Missing Connection header\n");
            return;
        };
        const ws_key = req.sec_websocket_key orelse {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Missing Sec-WebSocket-Key\n");
            return;
        };
        const ws_ver = req.sec_websocket_version orelse "";

        if (!ws.headerContainsToken(upgrade_hdr, "websocket") or
            !ws.headerContainsToken(conn_hdr, "upgrade") or
            !std.mem.eql(u8, ws_ver, "13") or
            ws_key.len == 0)
        {
            sendSimpleResponse(self.io, stream, "400 Bad Request", "text/plain; charset=utf-8", "Invalid WebSocket upgrade\n");
            return;
        }

        // Connect to backend RFB Unix socket before sending 101 Switching Protocols
        const unix_addr = std.Io.net.UnixAddress.init(route.unix_socket) catch {
            sendSimpleResponse(self.io, stream, "502 Bad Gateway", "text/plain; charset=utf-8", "Invalid Unix socket path\n");
            return;
        };
        const unix_stream = unix_addr.connect(self.io) catch {
            sendSimpleResponse(self.io, stream, "502 Bad Gateway", "text/plain; charset=utf-8", "VNC backend unavailable\n");
            return;
        };
        defer unix_stream.close(self.io);

        const negotiate_binary = if (req.sec_websocket_protocol) |proto|
            ws.headerContainsToken(proto, "binary")
        else
            false;

        ws.sendHandshakeResponse(self.io, stream, ws_key, negotiate_binary) catch return;

        // Run bidirectional bridge until either side disconnects
        ws.bridgeToUnixSocket(self.io, stream, unix_stream, trailing);
    }
};

// ── HTTP Parsing & Helpers ───────────────────────────────────────────────────

pub const HttpRequest = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    host: ?[]const u8 = null,
    x_forwarded_host: ?[]const u8 = null,
    x_forwarded_for: ?[]const u8 = null,
    origin: ?[]const u8 = null,
    cookie: ?[]const u8 = null,
    content_length: ?usize = null,
    upgrade: ?[]const u8 = null,
    connection: ?[]const u8 = null,
    sec_websocket_key: ?[]const u8 = null,
    sec_websocket_version: ?[]const u8 = null,
    sec_websocket_protocol: ?[]const u8 = null,
};

pub fn parseHttpRequest(header_block: []const u8) ?HttpRequest {
    var lines = std.mem.splitSequence(u8, header_block, "\r\n");
    const req_line = lines.next() orelse return null;

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return null;
    const target = parts.next() orelse return null;
    const version = parts.next() orelse return null;
    if (method.len == 0 or target.len == 0 or !std.mem.startsWith(u8, version, "HTTP/1.")) {
        return null;
    }

    var path = target;
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, target, '?')) |qidx| {
        path = target[0..qidx];
        query = target[qidx + 1 ..];
    }

    var req = HttpRequest{
        .method = method,
        .path = path,
        .query = query,
    };

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Host")) {
            req.host = val;
        } else if (std.ascii.eqlIgnoreCase(name, "X-Forwarded-Host")) {
            req.x_forwarded_host = val;
        } else if (std.ascii.eqlIgnoreCase(name, "X-Forwarded-For")) {
            req.x_forwarded_for = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Origin")) {
            req.origin = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Cookie")) {
            req.cookie = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            req.content_length = std.fmt.parseInt(usize, val, 10) catch return null;
        } else if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            req.upgrade = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            req.connection = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Key")) {
            req.sec_websocket_key = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Version")) {
            req.sec_websocket_version = val;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Protocol")) {
            req.sec_websocket_protocol = val;
        }
    }

    return req;
}

pub fn firstForwardedHost(xfh: ?[]const u8) ?[]const u8 {
    const raw = xfh orelse return null;
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |seg| {
        const trimmed = std.mem.trim(u8, seg, " \t");
        if (trimmed.len > 0) return trimmed;
    }
    return null;
}

/// Checks whether an `Origin` header's host matches the request's `X-Forwarded-Host` or `Host`
/// header (case-insensitive, normalizing default ports `:80` for http and `:443` for https).
pub fn originMatchesHost(origin: []const u8, host_header: []const u8) bool {
    const trimmed_host = std.mem.trim(u8, host_header, " \t");
    if (trimmed_host.len == 0) return false;

    const sep = std.mem.indexOf(u8, origin, "://") orelse return false;
    const scheme = origin[0..sep];
    const rest = origin[sep + 3 ..];
    if (rest.len == 0) return false;

    // Authority ends at '/', '?', or '#'
    var auth_end = rest.len;
    for (rest, 0..) |c, i| {
        if (c == '/' or c == '?' or c == '#') {
            auth_end = i;
            break;
        }
    }
    const origin_auth = rest[0..auth_end];
    if (origin_auth.len == 0) return false;

    const default_port: ?[]const u8 = if (std.ascii.eqlIgnoreCase(scheme, "https"))
        ":443"
    else if (std.ascii.eqlIgnoreCase(scheme, "http"))
        ":80"
    else
        return false;

    const norm_origin = stripDefaultPort(origin_auth, default_port.?);
    const norm_host = stripDefaultPort(trimmed_host, default_port.?);
    return std.ascii.eqlIgnoreCase(norm_origin, norm_host);
}

fn stripDefaultPort(authority: []const u8, port_suffix: []const u8) []const u8 {
    if (std.mem.endsWith(u8, authority, port_suffix)) {
        return authority[0 .. authority.len - port_suffix.len];
    }
    return authority;
}

pub fn isSafeRelPath(relpath: []const u8) bool {
    if (relpath.len == 0) return false;
    if (relpath[0] == '/') return false;
    if (std.mem.indexOfScalar(u8, relpath, 0) != null) return false;
    if (std.mem.indexOfScalar(u8, relpath, '\\') != null) return false;
    if (std.mem.indexOf(u8, relpath, "..") != null) return false;

    var segs = std.mem.splitScalar(u8, relpath, '/');
    while (segs.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
            return false;
        }
    }
    return true;
}

fn isInsideBaseDir(base_real: []const u8, target_real: []const u8) bool {
    const trimmed_base = std.mem.trimEnd(u8, base_real, "/");
    if (target_real.len <= trimmed_base.len) return false;
    if (!std.mem.startsWith(u8, target_real, trimmed_base)) return false;
    return target_real[trimmed_base.len] == '/';
}

fn percentDecodePath(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);

    var i: usize = 0;
    while (i < input.len) : (i += 1) {
        if (input[i] == '%') {
            if (i + 2 >= input.len) return error.InvalidPercentEncoding;
            const hi = parseHexNibble(input[i + 1]) orelse return error.InvalidPercentEncoding;
            const lo = parseHexNibble(input[i + 2]) orelse return error.InvalidPercentEncoding;
            try out.append(allocator, (@as(u8, hi) << 4) | @as(u8, lo));
            i += 2;
        } else {
            try out.append(allocator, input[i]);
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn parseHexNibble(c: u8) ?u4 {
    if (c >= '0' and c <= '9') return @intCast(c - '0');
    if (c >= 'a' and c <= 'f') return @intCast(c - 'a' + 10);
    if (c >= 'A' and c <= 'F') return @intCast(c - 'A' + 10);
    return null;
}

pub fn mimeTypeForPath(path: []const u8) []const u8 {
    if (std.mem.endsWith(u8, path, ".js") or std.mem.endsWith(u8, path, ".mjs")) {
        return "application/javascript; charset=utf-8";
    }
    if (std.mem.endsWith(u8, path, ".css")) return "text/css; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".svg")) return "image/svg+xml";
    if (std.mem.endsWith(u8, path, ".png")) return "image/png";
    if (std.mem.endsWith(u8, path, ".html") or std.mem.endsWith(u8, path, ".htm")) return "text/html; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".json")) return "application/json; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".ico")) return "image/x-icon";
    if (std.mem.endsWith(u8, path, ".woff2")) return "font/woff2";
    if (std.mem.endsWith(u8, path, ".woff")) return "font/woff";
    if (std.mem.endsWith(u8, path, ".ttf")) return "font/ttf";
    if (std.mem.endsWith(u8, path, ".mp3")) return "audio/mpeg";
    if (std.mem.endsWith(u8, path, ".oga") or std.mem.endsWith(u8, path, ".ogg")) return "audio/ogg";
    return "application/octet-stream";
}

// ── HTML Templating ──────────────────────────────────────────────────────────

fn htmlEscapeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (input) |c| {
        switch (c) {
            '&' => try out.appendSlice(allocator, "&amp;"),
            '<' => try out.appendSlice(allocator, "&lt;"),
            '>' => try out.appendSlice(allocator, "&gt;"),
            '"' => try out.appendSlice(allocator, "&quot;"),
            '\'' => try out.appendSlice(allocator, "&#39;"),
            else => try out.append(allocator, c),
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn replaceAllAlloc(allocator: std.mem.Allocator, haystack: []const u8, needle: []const u8, replacement: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var start: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, start, needle)) |idx| {
        try out.appendSlice(allocator, haystack[start..idx]);
        try out.appendSlice(allocator, replacement);
        start = idx + needle.len;
    }
    try out.appendSlice(allocator, haystack[start..]);
    return try out.toOwnedSlice(allocator);
}

pub fn renderUiHtml(allocator: std.mem.Allocator, route: config.RouteConfig) ![]u8 {
    const safe_title = try htmlEscapeAlloc(allocator, route.title);
    defer allocator.free(safe_title);
    const safe_name = try htmlEscapeAlloc(allocator, route.name);
    defer allocator.free(safe_name);

    const step1 = try replaceAllAlloc(allocator, ui_html_template, "{{TITLE}}", safe_title);
    defer allocator.free(step1);
    return try replaceAllAlloc(allocator, step1, "{{ROUTE_NAME}}", safe_name);
}

pub fn renderLoginHtml(allocator: std.mem.Allocator, route: config.RouteConfig, query: []const u8) ![]u8 {
    const safe_title = try htmlEscapeAlloc(allocator, route.title);
    defer allocator.free(safe_title);
    const safe_name = try htmlEscapeAlloc(allocator, route.name);
    defer allocator.free(safe_name);

    const action = try std.fmt.allocPrint(allocator, "{s}/login", .{route.path});
    defer allocator.free(action);

    const err_block: []const u8 = if (queryHasParam(query, "err", "rate"))
        "<div class=\"error\">Too many failed attempts. Please wait 5 minutes and try again.</div>"
    else if (queryHasParam(query, "err", "1"))
        "<div class=\"error\">Invalid password. Please try again.</div>"
    else
        "";

    const s1 = try replaceAllAlloc(allocator, login_html_template, "{{TITLE}}", safe_title);
    defer allocator.free(s1);
    const s2 = try replaceAllAlloc(allocator, s1, "{{ROUTE_NAME}}", safe_name);
    defer allocator.free(s2);
    const s3 = try replaceAllAlloc(allocator, s2, "{{LOGIN_ACTION}}", action);
    defer allocator.free(s3);
    return try replaceAllAlloc(allocator, s3, "{{ERROR_BLOCK}}", err_block);
}

fn queryHasParam(query: []const u8, key: []const u8, val: []const u8) bool {
    var parts = std.mem.splitScalar(u8, query, '&');
    while (parts.next()) |part| {
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse continue;
        if (std.mem.eql(u8, part[0..eq], key) and std.mem.eql(u8, part[eq + 1 ..], val)) {
            return true;
        }
    }
    return false;
}

// ── Network Helpers ──────────────────────────────────────────────────────────

fn resolveListenAddress(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (std.Io.net.IpAddress.parse(host, port)) |addr| {
        return addr;
    } else |_| {}
    return std.Io.net.IpAddress.resolve(io, host, port);
}

fn setHttpSocketTimeouts(stream: std.Io.net.Stream) void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    const fd = stream.socket.handle;
    const rcv_tv = std.posix.timeval{ .sec = @intCast(http_recv_timeout_sec), .usec = 0 };
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&rcv_tv)) catch {};
    const snd_tv = std.posix.timeval{ .sec = @intCast(http_send_timeout_sec), .usec = 0 };
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&snd_tv)) catch {};
    const one: c_int = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

fn formatIpAddress(addr: std.Io.net.IpAddress, buf: *[64]u8) []const u8 {
    return switch (addr) {
        .ip4 => |v4| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
            v4.bytes[0],
            v4.bytes[1],
            v4.bytes[2],
            v4.bytes[3],
        }) catch "unknown",
        .ip6 => |v6| std.fmt.bufPrint(
            buf,
            "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}",
            .{
                v6.bytes[0],  v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
                v6.bytes[4],  v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
                v6.bytes[8],  v6.bytes[9],  v6.bytes[10], v6.bytes[11],
                v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15],
            },
        ) catch "unknown",
    };
}

fn sendSimpleResponse(
    io: std.Io,
    stream: std.Io.net.Stream,
    status: []const u8,
    content_type: []const u8,
    body: []const u8,
) void {
    sendResponse(io, stream, status, content_type, "", body, body.len);
}

fn sendResponse(
    io: std.Io,
    stream: std.Io.net.Stream,
    status: []const u8,
    content_type: []const u8,
    extra_headers: []const u8,
    body: []const u8,
    content_length: usize,
) void {
    var hdr_buf: [2048]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {s}\r\n" ++
            "Content-Type: {s}\r\n" ++
            "Content-Length: {d}\r\n" ++
            "{s}" ++
            "{s}" ++
            "Connection: close\r\n" ++
            "\r\n",
        .{ status, content_type, content_length, security_headers, extra_headers },
    ) catch return;

    var wbuf: [4096]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.writeAll(hdr) catch return;
    if (body.len > 0) {
        writer.interface.writeAll(body) catch return;
    }
    writer.interface.flush() catch return;
}

// ── Unit & End-to-End Integration Tests ──────────────────────────────────────

test "originMatchesHost allows same-origin and blocks cross-site hosts" {
    try std.testing.expect(originMatchesHost("https://vnc.example.com", "vnc.example.com"));
    try std.testing.expect(originMatchesHost("https://VNC.EXAMPLE.COM:443", "vnc.example.com"));
    try std.testing.expect(originMatchesHost("http://127.0.0.1:16090", "127.0.0.1:16090"));
    try std.testing.expect(originMatchesHost("http://example.com:80", "example.com"));

    try std.testing.expect(!originMatchesHost("https://evil.example", "vnc.example.com"));
    try std.testing.expect(!originMatchesHost("https://vnc.example.com:8443", "vnc.example.com"));
    try std.testing.expect(!originMatchesHost("null", "vnc.example.com"));
    try std.testing.expect(!originMatchesHost("javascript://vnc.example.com", "vnc.example.com"));
    try std.testing.expect(!originMatchesHost("https://vnc.example.com", ""));
}

test "isSafeRelPath blocks directory traversal, backslashes, null bytes, and leading slashes" {
    try std.testing.expect(isSafeRelPath("core/rfb.js"));
    try std.testing.expect(isSafeRelPath("app/styles/base.css"));
    try std.testing.expect(!isSafeRelPath(""));
    try std.testing.expect(!isSafeRelPath("/etc/passwd"));
    try std.testing.expect(!isSafeRelPath("../secret.txt"));
    try std.testing.expect(!isSafeRelPath("core/../../secret.txt"));
    try std.testing.expect(!isSafeRelPath("core\\rfb.js"));
    try std.testing.expect(!isSafeRelPath("core/rfb.js\x00.png"));
    try std.testing.expect(!isSafeRelPath("./core/rfb.js"));
}

test "mimeTypeForPath returns accurate Content-Types" {
    try std.testing.expectEqualStrings("application/javascript; charset=utf-8", mimeTypeForPath("core/rfb.js"));
    try std.testing.expectEqualStrings("text/css; charset=utf-8", mimeTypeForPath("styles/app.css"));
    try std.testing.expectEqualStrings("image/svg+xml", mimeTypeForPath("icon.svg"));
    try std.testing.expectEqualStrings("image/png", mimeTypeForPath("icon.png"));
    try std.testing.expectEqualStrings("application/octet-stream", mimeTypeForPath("data.bin"));
}

fn testSendHttpRequest(allocator: std.mem.Allocator, io: std.Io, port: u16, raw_req: []const u8) ![]u8 {
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var wbuf: [4096]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll(raw_req);
    try writer.interface.flush();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var rbuf: [4096]u8 = undefined;
    while (true) {
        var reader = stream.reader(io, &.{});
        var vec = [_][]u8{rbuf[0..]};
        const n = reader.interface.readVec(&vec) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        try out.appendSlice(allocator, rbuf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

fn extractHeaderValue(resp: []const u8, header_name: []const u8) ?[]const u8 {
    const hdr_end = std.mem.indexOf(u8, resp, "\r\n\r\n") orelse resp.len;
    var lines = std.mem.splitSequence(u8, resp[0..hdr_end], "\r\n");
    _ = lines.next(); // status line
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(name, header_name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

const MockRfbServer = struct {
    io: std.Io,
    unix_server: std.Io.net.Server,
    received_len: std.atomic.Value(usize) = .init(0),
    received_buf: [64]u8 = .{0} ** 64,

    fn run(self: *MockRfbServer) void {
        const client = self.unix_server.accept(self.io) catch return;
        defer client.close(self.io);

        // 1. Send RFB protocol version banner to WS client
        var wbuf: [128]u8 = undefined;
        var writer = client.writer(self.io, &wbuf);
        writer.interface.writeAll("RFB 003.008\n") catch return;
        writer.interface.flush() catch return;

        // 2. Read client's RFB version reply back through the WS bridge
        var total: usize = 0;
        while (total < 12) {
            var reader = client.reader(self.io, &.{});
            var vec = [_][]u8{self.received_buf[total..12]};
            const n = reader.interface.readVec(&vec) catch break;
            if (n == 0) break;
            total += n;
        }
        self.received_len.store(total, .release);

        // 3. Echo a second RFB payload ("OK-RFB!") back to WS client
        writer.interface.writeAll("OK-RFB!") catch return;
        writer.interface.flush() catch return;
    }
};

test "end-to-end HTTP auth, static security, Origin CSRF check, and WS <-> Unix RFB bridge" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // Set up temporary novnc dir and secret outside file + Unix socket path
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "novnc/core");
    try tmp.dir.writeFile(io, .{
        .sub_path = "novnc/core/rfb.js",
        .data = "export default class RFB {}\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "secret.txt",
        .data = "TOP-SECRET-OUTSIDE-NOVNC\n",
    });

    const abs_tmp = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(abs_tmp);

    const novnc_path = try std.fs.path.join(allocator, &.{ abs_tmp, "novnc" });
    defer allocator.free(novnc_path);

    // Keep Unix socket path short (<104 bytes on macOS) using /tmp-like short path inside tmpDir?
    // Wait: let's check abs_tmp length and use a short relative/tmp path if needed.
    // On macOS, Zig's `.zig-cache/tmp/<hash>` is ~65 bytes, well under the 104-byte sun_path limit.
    const sock_path = try std.fs.path.join(allocator, &.{ abs_tmp, "rfb.sock" });
    defer allocator.free(sock_path);

    // Start mock RFB Unix socket server
    const unix_addr = try std.Io.net.UnixAddress.init(sock_path);
    const unix_server = try unix_addr.listen(io, .{});
    var mock_rfb = MockRfbServer{
        .io = io,
        .unix_server = unix_server,
    };
    const rfb_thread = try std.Thread.spawn(.{}, MockRfbServer.run, .{&mock_rfb});
    defer {
        mock_rfb.unix_server.deinit(io);
    }

    // Build config
    const toml = try std.fmt.allocPrint(
        allocator,
        \\listen = "127.0.0.1:16090"
        \\session_secret = "test-secret-0123456789abcdef"
        \\session_ttl_hours = 24
        \\secure_cookie = false
        \\novnc_dir = "{s}"
        \\
        \\[[routes]]
        \\name = "profile1"
        \\path = "/profile1"
        \\unix_socket = "{s}"
        \\password = "pass+1&2"
        \\title = "Profile 1 <Test>"
        \\
        \\[[routes]]
        \\name = "profile2"
        \\path = "/profile2"
        \\unix_socket = "{s}"
        \\password = "other-password"
        \\title = "Profile 2"
        \\
    ,
        .{ novnc_path, sock_path, sock_path },
    );
    defer allocator.free(toml);

    var loaded = try config.loadFromString(allocator, io, toml);
    defer loaded.deinit();

    // Start zvnc server on ephemeral localhost port
    const bind_addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try Server.initAtAddress(allocator, io, loaded.config, bind_addr);
    defer srv.deinit();

    const port = srv.listenPort();
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&srv});
    defer {
        srv.requestShutdown();
        srv_thread.join();
    }

    // 1. GET /health
    {
        const resp = try testSendHttpRequest(allocator, io, port, "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "X-Robots-Tag: noindex, nofollow\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "{\"status\":\"ok\",\"routes\":2}") != null);
    }

    // 2. GET /profile1 -> 308 Permanent Redirect to /profile1/
    {
        const resp = try testSendHttpRequest(allocator, io, port, "GET /profile1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expectEqualStrings("/profile1/", extractHeaderValue(resp, "Location").?);
    }

    // 3. Unauthenticated GET /profile1/ -> Login HTML page (HTML-escaped title)
    {
        const resp = try testSendHttpRequest(allocator, io, port, "GET /profile1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "action=\"/profile1/login\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "Profile 1 &lt;Test&gt;") != null);
    }

    // 4. Unauthenticated GET /profile1/novnc/core/rfb.js & /profile1/ws -> 401
    {
        const r_static = try testSendHttpRequest(allocator, io, port, "GET /profile1/novnc/core/rfb.js HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(r_static);
        try std.testing.expect(std.mem.startsWith(u8, r_static, "HTTP/1.1 401 Unauthorized\r\n"));

        const r_ws = try testSendHttpRequest(allocator, io, port, "GET /profile1/ws HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(r_ws);
        try std.testing.expect(std.mem.startsWith(u8, r_ws, "HTTP/1.1 401 Unauthorized\r\n"));
    }

    // 5. Bad password rejected -> 303 to /profile1/?err=1; 8 failures from an IP triggers 429 on 9th
    {
        const bad_req =
            "POST /profile1/login HTTP/1.1\r\n" ++
            "Host: 127.0.0.1\r\n" ++
            "X-Forwarded-For: 203.0.113.99\r\n" ++
            "Content-Type: application/x-www-form-urlencoded\r\n" ++
            "Content-Length: 14\r\n\r\n" ++
            "password=wrong";
        for (0..8) |_| {
            const resp = try testSendHttpRequest(allocator, io, port, bad_req);
            defer allocator.free(resp);
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 303 See Other\r\n"));
            try std.testing.expectEqualStrings("/profile1/?err=1", extractHeaderValue(resp, "Location").?);
        }
        const rate_resp = try testSendHttpRequest(allocator, io, port, bad_req);
        defer allocator.free(rate_resp);
        try std.testing.expect(std.mem.startsWith(u8, rate_resp, "HTTP/1.1 429 Too Many Requests\r\n"));
    }

    // 6. Good password (URL-encoded "pass+1&2" -> "pass%2B1%262") issues signed cookie
    var cookie_pair_owned: []u8 = undefined;
    {
        const body = "password=pass%2B1%262";
        const login_req = try std.fmt.allocPrint(
            allocator,
            "POST /profile1/login HTTP/1.1\r\n" ++
                "Host: 127.0.0.1\r\n" ++
                "X-Forwarded-For: 198.51.100.10\r\n" ++
                "Content-Type: application/x-www-form-urlencoded\r\n" ++
                "Content-Length: {d}\r\n\r\n" ++
                "{s}",
            .{ body.len, body },
        );
        defer allocator.free(login_req);

        const resp = try testSendHttpRequest(allocator, io, port, login_req);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 303 See Other\r\n"));
        try std.testing.expectEqualStrings("/profile1/", extractHeaderValue(resp, "Location").?);

        const set_cookie = extractHeaderValue(resp, "Set-Cookie").?;
        try std.testing.expect(std.mem.startsWith(u8, set_cookie, "zvnc_profile1="));
        try std.testing.expect(std.mem.indexOf(u8, set_cookie, "Path=/profile1/; HttpOnly; SameSite=Strict;") != null);

        const semi = std.mem.indexOfScalar(u8, set_cookie, ';').?;
        cookie_pair_owned = try allocator.dupe(u8, set_cookie[0..semi]);
    }
    defer allocator.free(cookie_pair_owned);

    // 7. Authenticated GET /profile1/ serves embedded dark noVNC viewer
    {
        const req_str = try std.fmt.allocPrint(
            allocator,
            "GET /profile1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {s}\r\n\r\n",
            .{cookie_pair_owned},
        );
        defer allocator.free(req_str);
        const resp = try testSendHttpRequest(allocator, io, port, req_str);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "./novnc/core/rfb.js") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "Profile 1 &lt;Test&gt;") != null);
    }

    // 7b. Cookie for profile1 must NOT authenticate profile2 (even if value is copied to zvnc_profile2)
    {
        const eq_idx = std.mem.indexOfScalar(u8, cookie_pair_owned, '=').?;
        const p1_val = cookie_pair_owned[eq_idx + 1 ..];
        const forged_req = try std.fmt.allocPrint(
            allocator,
            "GET /profile2/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: zvnc_profile2={s}\r\n\r\n",
            .{p1_val},
        );
        defer allocator.free(forged_req);
        const resp = try testSendHttpRequest(allocator, io, port, forged_req);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 401 Unauthorized\r\n"));
    }

    // 8. Authenticated static file serving + path traversal rejection
    {
        const ok_req = try std.fmt.allocPrint(
            allocator,
            "GET /profile1/novnc/core/rfb.js HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {s}\r\n\r\n",
            .{cookie_pair_owned},
        );
        defer allocator.free(ok_req);
        const ok_resp = try testSendHttpRequest(allocator, io, port, ok_req);
        defer allocator.free(ok_resp);
        try std.testing.expect(std.mem.startsWith(u8, ok_resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expectEqualStrings("application/javascript; charset=utf-8", extractHeaderValue(ok_resp, "Content-Type").?);
        try std.testing.expect(std.mem.indexOf(u8, ok_resp, "export default class RFB") != null);

        const trav_paths = [_][]const u8{
            "/profile1/novnc/../secret.txt",
            "/profile1/novnc/core/../../secret.txt",
            "/profile1/novnc/%2e%2e/secret.txt",
            "/profile1/novnc/core\\rfb.js",
        };
        for (trav_paths) |tp| {
            const treq = try std.fmt.allocPrint(
                allocator,
                "GET {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {s}\r\n\r\n",
                .{ tp, cookie_pair_owned },
            );
            defer allocator.free(treq);
            const tresp = try testSendHttpRequest(allocator, io, port, treq);
            defer allocator.free(tresp);
            try std.testing.expect(std.mem.startsWith(u8, tresp, "HTTP/1.1 403 Forbidden\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, tresp, "TOP-SECRET") == null);
        }
    }

    // 9. Cross-Site WebSocket Hijacking blocked (Origin mismatch -> 403)
    {
        const bad_origin_req = try std.fmt.allocPrint(
            allocator,
            "GET /profile1/ws HTTP/1.1\r\n" ++
                "Host: vnc.example.com\r\n" ++
                "Origin: https://evil.example\r\n" ++
                "Cookie: {s}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
                "Sec-WebSocket-Version: 13\r\n\r\n",
            .{cookie_pair_owned},
        );
        defer allocator.free(bad_origin_req);
        const resp = try testSendHttpRequest(allocator, io, port, bad_origin_req);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 403 Forbidden\r\n"));
    }

    // 10. Authenticated same-origin WS <-> Unix socket RFB bidirectional test
    {
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", port);
        const client_stream = try addr.connect(io, .{ .mode = .stream });
        defer client_stream.close(io);

        const ws_req = try std.fmt.allocPrint(
            allocator,
            "GET /profile1/ws HTTP/1.1\r\n" ++
                "Host: 127.0.0.1:{d}\r\n" ++
                "X-Forwarded-Host: vnc.example.com\r\n" ++
                "Origin: https://vnc.example.com\r\n" ++
                "Cookie: {s}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
                "Sec-WebSocket-Version: 13\r\n" ++
                "Sec-WebSocket-Protocol: binary\r\n\r\n",
            .{ port, cookie_pair_owned },
        );
        defer allocator.free(ws_req);

        var wbuf: [1024]u8 = undefined;
        var writer = client_stream.writer(io, &wbuf);
        try writer.interface.writeAll(ws_req);
        try writer.interface.flush();

        // Read HTTP 101 handshake response (and any pipelined first WS frame)
        var rx_buf: [2048]u8 = undefined;
        var rx_len: usize = 0;
        var hdr_end: ?usize = null;
        while (hdr_end == null) {
            var reader = client_stream.reader(io, &.{});
            var vec = [_][]u8{rx_buf[rx_len..]};
            const n = try reader.interface.readVec(&vec);
            try std.testing.expect(n > 0);
            rx_len += n;
            hdr_end = std.mem.indexOf(u8, rx_buf[0..rx_len], "\r\n\r\n");
        }

        const resp_hdrs = rx_buf[0 .. hdr_end.? + 4];
        try std.testing.expect(std.mem.startsWith(u8, resp_hdrs, "HTTP/1.1 101 Switching Protocols\r\n"));
        try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", extractHeaderValue(resp_hdrs, "Sec-WebSocket-Accept").?);
        try std.testing.expectEqualStrings("binary", extractHeaderValue(resp_hdrs, "Sec-WebSocket-Protocol").?);

        // Shift remaining bytes (first WS frame from mock RFB server) to front of rx_buf
        var frame_pos: usize = hdr_end.? + 4;
        var frame_len: usize = rx_len - frame_pos;
        std.mem.copyForwards(u8, rx_buf[0..frame_len], rx_buf[frame_pos..rx_len]);
        frame_pos = 0;

        // Read until we have the full RFB banner binary frame ("RFB 003.008\n" = 12 bytes + 2 byte hdr = 14 bytes)
        while (frame_len < 14) {
            var reader = client_stream.reader(io, &.{});
            var vec = [_][]u8{rx_buf[frame_len..]};
            const n = try reader.interface.readVec(&vec);
            try std.testing.expect(n > 0);
            frame_len += n;
        }
        const h1 = (try ws.decodeFrameHeader(rx_buf[0..frame_len])).?;
        try std.testing.expectEqual(ws.Opcode.binary, h1.opcode);
        try std.testing.expect(!h1.masked);
        try std.testing.expectEqualStrings("RFB 003.008\n", rx_buf[h1.header_len .. h1.header_len + @as(usize, @intCast(h1.payload_len))]);

        const consumed1 = h1.header_len + @as(usize, @intCast(h1.payload_len));
        frame_len -= consumed1;
        std.mem.copyForwards(u8, rx_buf[0..frame_len], rx_buf[consumed1 .. consumed1 + frame_len]);

        // Send a client Ping frame and verify Pong response
        const ping_frame = try ws.encodeFrameAlloc(allocator, true, .ping, "hi", .{ 0x11, 0x22, 0x33, 0x44 });
        defer allocator.free(ping_frame);
        try writer.interface.writeAll(ping_frame);
        try writer.interface.flush();

        while (frame_len < 4) {
            var reader = client_stream.reader(io, &.{});
            var vec = [_][]u8{rx_buf[frame_len..]};
            const n = try reader.interface.readVec(&vec);
            try std.testing.expect(n > 0);
            frame_len += n;
        }
        const h_pong = (try ws.decodeFrameHeader(rx_buf[0..frame_len])).?;
        try std.testing.expectEqual(ws.Opcode.pong, h_pong.opcode);
        try std.testing.expectEqualStrings("hi", rx_buf[h_pong.header_len .. h_pong.header_len + 2]);
        const consumed_pong = h_pong.header_len + 2;
        frame_len -= consumed_pong;
        std.mem.copyForwards(u8, rx_buf[0..frame_len], rx_buf[consumed_pong .. consumed_pong + frame_len]);

        // Send fragmented masked RFB reply ("RFB 003." + "008\n") to Unix socket
        const f_part1 = try ws.encodeFrameAlloc(allocator, false, .binary, "RFB 003.", .{ 0xAA, 0xBB, 0xCC, 0xDD });
        defer allocator.free(f_part1);
        const f_part2 = try ws.encodeFrameAlloc(allocator, true, .continuation, "008\n", .{ 0x12, 0x34, 0x56, 0x78 });
        defer allocator.free(f_part2);
        try writer.interface.writeAll(f_part1);
        try writer.interface.writeAll(f_part2);
        try writer.interface.flush();

        // Expect "OK-RFB!" (7 bytes + 2 byte header = 9 bytes) back from mock RFB server
        while (frame_len < 9) {
            var reader = client_stream.reader(io, &.{});
            var vec = [_][]u8{rx_buf[frame_len..]};
            const n = try reader.interface.readVec(&vec);
            try std.testing.expect(n > 0);
            frame_len += n;
        }
        const h2 = (try ws.decodeFrameHeader(rx_buf[0..frame_len])).?;
        try std.testing.expectEqual(ws.Opcode.binary, h2.opcode);
        try std.testing.expectEqualStrings("OK-RFB!", rx_buf[h2.header_len .. h2.header_len + 7]);

        // Send clean WS Close frame
        const close_frame = try ws.encodeFrameAlloc(allocator, true, .close, &.{ 0x03, 0xE8 }, .{ 0x01, 0x02, 0x03, 0x04 });
        defer allocator.free(close_frame);
        try writer.interface.writeAll(close_frame);
        try writer.interface.flush();
    }

    rfb_thread.join();
    const got_len = mock_rfb.received_len.load(.acquire);
    try std.testing.expectEqualStrings("RFB 003.008\n", mock_rfb.received_buf[0..got_len]);

    // 11. POST /profile1/logout clears cookie
    {
        const logout_req = "POST /profile1/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n";
        const resp = try testSendHttpRequest(allocator, io, port, logout_req);
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 303 See Other\r\n"));
        try std.testing.expectEqualStrings("/profile1/", extractHeaderValue(resp, "Location").?);
        const sc = extractHeaderValue(resp, "Set-Cookie").?;
        try std.testing.expect(std.mem.indexOf(u8, sc, "zvnc_profile1=;") != null);
        try std.testing.expect(std.mem.indexOf(u8, sc, "Max-Age=0") != null);
    }

    // 12. Unknown route -> 404
    {
        const resp = try testSendHttpRequest(allocator, io, port, "GET /does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        defer allocator.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
    }
}
