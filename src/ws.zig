const std = @import("std");
const builtin = @import("builtin");

pub const rfc6455_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const max_frame_payload: u64 = 16 * 1024 * 1024; // 16 MiB cap per WS frame
pub const rfb_chunk_size: usize = 32 * 1024; // 32 KiB chunks for RFB -> WS
pub const ws_ping_interval_ms: i64 = 25_000; // 25s WebSocket ping keepalive
pub const ws_recv_timeout_sec: u32 = 90; // >3x ping interval; idle-safe while detecting dead peers
pub const ws_send_timeout_sec: u32 = 30;

pub const WsError = error{
    ConnectionClosed,
    InvalidFrame,
    UnmaskedClientFrame,
    ControlFrameTooLarge,
    FragmentedControlFrame,
    UnexpectedContinuation,
    MessageTooLarge,
    UnsupportedOpcode,
};

pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,
};

pub const FrameHeader = struct {
    fin: bool,
    opcode: Opcode,
    masked: bool,
    payload_len: u64,
    mask_key: [4]u8 = .{ 0, 0, 0, 0 },
    header_len: usize,
};

/// Computes RFC 6455 `Sec-WebSocket-Accept = base64(SHA1(key + GUID))`.
pub fn computeAcceptKey(key: []const u8, out_buf: *[28]u8) []const u8 {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(key);
    hasher.update(rfc6455_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    return std.base64.standard.Encoder.encode(out_buf, &digest);
}

/// Checks if a comma-separated HTTP header value contains `token` (case-insensitive).
pub fn headerContainsToken(header_val: []const u8, token: []const u8) bool {
    var parts = std.mem.splitScalar(u8, header_val, ',');
    while (parts.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (std.ascii.eqlIgnoreCase(trimmed, token)) return true;
    }
    return false;
}

/// Applies or reverses the 4-byte RFC 6455 XOR mask in place, starting at payload byte `offset`.
pub fn applyMaskOffset(data: []u8, mask_key: [4]u8, offset: u64) void {
    const base: usize = @intCast(offset & 3);
    for (data, 0..) |*b, i| {
        b.* ^= mask_key[(base + i) & 3];
    }
}

/// Applies or reverses the 4-byte RFC 6455 XOR mask from offset 0.
pub fn applyMask(data: []u8, mask_key: [4]u8) void {
    applyMaskOffset(data, mask_key, 0);
}

/// Encodes an unmasked server-to-client RFC 6455 frame header into `out_buf` (max 10 bytes).
pub fn encodeServerFrameHeader(fin: bool, opcode: Opcode, payload_len: u64, out_buf: *[10]u8) []const u8 {
    const fin_bit: u8 = if (fin) 0x80 else 0x00;
    out_buf[0] = fin_bit | @as(u8, @intFromEnum(opcode));

    if (payload_len < 126) {
        out_buf[1] = @intCast(payload_len);
        return out_buf[0..2];
    } else if (payload_len <= 0xFFFF) {
        out_buf[1] = 126;
        std.mem.writeInt(u16, out_buf[2..4], @intCast(payload_len), .big);
        return out_buf[0..4];
    } else {
        out_buf[1] = 127;
        std.mem.writeInt(u64, out_buf[2..10], payload_len, .big);
        return out_buf[0..10];
    }
}

/// Decodes an RFC 6455 frame header from `buf`. Returns `null` if more bytes are needed.
pub fn decodeFrameHeader(buf: []const u8) WsError!?FrameHeader {
    if (buf.len < 2) return null;

    const b0 = buf[0];
    const b1 = buf[1];
    if ((b0 & 0x70) != 0) return error.InvalidFrame;

    const fin = (b0 & 0x80) != 0;
    const opcode: Opcode = @enumFromInt(@as(u4, @truncate(b0 & 0x0F)));
    const masked = (b1 & 0x80) != 0;
    const len7: u8 = b1 & 0x7F;

    var pos: usize = 2;
    var payload_len: u64 = len7;
    if (len7 == 126) {
        if (buf.len < pos + 2) return null;
        payload_len = std.mem.readInt(u16, buf[pos..][0..2], .big);
        pos += 2;
    } else if (len7 == 127) {
        if (buf.len < pos + 8) return null;
        payload_len = std.mem.readInt(u64, buf[pos..][0..8], .big);
        // RFC 6455 Section 5.2: MSB must be 0
        if ((payload_len & (@as(u64, 1) << 63)) != 0) return error.InvalidFrame;
        pos += 8;
    }

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (buf.len < pos + 4) return null;
        @memcpy(&mask_key, buf[pos..][0..4]);
        pos += 4;
    }

    return .{
        .fin = fin,
        .opcode = opcode,
        .masked = masked,
        .payload_len = payload_len,
        .mask_key = mask_key,
        .header_len = pos,
    };
}

/// Encodes a full RFC 6455 frame (client masked or server unmasked) into an allocated slice.
/// Useful for tests and protocol tooling.
pub fn encodeFrameAlloc(
    allocator: std.mem.Allocator,
    fin: bool,
    opcode: Opcode,
    payload: []const u8,
    mask_key: ?[4]u8,
) ![]u8 {
    const ext_len: usize = if (payload.len < 126)
        0
    else if (payload.len <= 0xFFFF)
        2
    else
        8;
    const mask_len: usize = if (mask_key != null) 4 else 0;
    const out = try allocator.alloc(u8, 2 + ext_len + mask_len + payload.len);
    var pos: usize = 0;

    out[pos] = (if (fin) @as(u8, 0x80) else @as(u8, 0x00)) | @as(u8, @intFromEnum(opcode));
    pos += 1;

    const mask_bit: u8 = if (mask_key != null) 0x80 else 0x00;
    if (payload.len < 126) {
        out[pos] = mask_bit | @as(u8, @intCast(payload.len));
        pos += 1;
    } else if (payload.len <= 0xFFFF) {
        out[pos] = mask_bit | 126;
        pos += 1;
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(payload.len), .big);
        pos += 2;
    } else {
        out[pos] = mask_bit | 127;
        pos += 1;
        std.mem.writeInt(u64, out[pos..][0..8], @intCast(payload.len), .big);
        pos += 8;
    }

    if (mask_key) |mk| {
        @memcpy(out[pos..][0..4], &mk);
        pos += 4;
    }

    if (payload.len > 0) {
        @memcpy(out[pos..][0..payload.len], payload);
        if (mask_key) |mk| {
            applyMask(out[pos..][0..payload.len], mk);
        }
    }

    return out;
}

/// Sends the HTTP 101 Switching Protocols response for a validated WebSocket upgrade request.
pub fn sendHandshakeResponse(
    io: std.Io,
    stream: std.Io.net.Stream,
    ws_key: []const u8,
    negotiate_binary_subprotocol: bool,
) !void {
    var accept_buf: [28]u8 = undefined;
    const accept = computeAcceptKey(ws_key, &accept_buf);

    var resp_buf: [512]u8 = undefined;
    const resp = if (negotiate_binary_subprotocol)
        try std.fmt.bufPrint(
            &resp_buf,
            "HTTP/1.1 101 Switching Protocols\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Accept: {s}\r\n" ++
                "Sec-WebSocket-Protocol: binary\r\n" ++
                "\r\n",
            .{accept},
        )
    else
        try std.fmt.bufPrint(
            &resp_buf,
            "HTTP/1.1 101 Switching Protocols\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Accept: {s}\r\n" ++
                "\r\n",
            .{accept},
        );

    var wbuf: [512]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll(resp);
    try writer.interface.flush();
}

/// Thread-safe unmasked RFC 6455 frame writer.
pub fn writeServerFrame(
    io: std.Io,
    stream: std.Io.net.Stream,
    write_mutex: *std.Io.Mutex,
    fin: bool,
    opcode: Opcode,
    payload: []const u8,
) !void {
    var hdr_buf: [10]u8 = undefined;
    const hdr = encodeServerFrameHeader(fin, opcode, payload.len, &hdr_buf);

    write_mutex.lockUncancelable(io);
    defer write_mutex.unlock(io);

    var wbuf: [4096]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll(hdr);
    if (payload.len > 0) {
        try writer.interface.writeAll(payload);
    }
    try writer.interface.flush();
}

fn writeStreamAll(io: std.Io, stream: std.Io.net.Stream, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll(data);
    try writer.interface.flush();
}

const BufferedReader = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    buf: [16384]u8 = undefined,
    pos: usize = 0,
    len: usize = 0,

    fn init(io: std.Io, stream: std.Io.net.Stream, initial: []const u8) BufferedReader {
        var r = BufferedReader{
            .io = io,
            .stream = stream,
        };
        if (initial.len > 0) {
            const copy_len = @min(initial.len, r.buf.len);
            @memcpy(r.buf[0..copy_len], initial[0..copy_len]);
            r.len = copy_len;
        }
        return r;
    }

    fn readExact(self: *BufferedReader, dest: []u8) !void {
        var filled: usize = 0;
        while (filled < dest.len) {
            const avail = self.len - self.pos;
            if (avail > 0) {
                const take = @min(avail, dest.len - filled);
                @memcpy(dest[filled..][0..take], self.buf[self.pos..][0..take]);
                self.pos += take;
                filled += take;
                continue;
            }
            self.pos = 0;
            self.len = 0;

            if (dest.len - filled >= self.buf.len) {
                var reader = self.stream.reader(self.io, &.{});
                var vec = [_][]u8{dest[filled..]};
                const n = reader.interface.readVec(&vec) catch |err| switch (err) {
                    error.EndOfStream => return error.ConnectionClosed,
                    else => {
                        if (reader.err) |net_err| return net_err;
                        return err;
                    },
                };
                if (n == 0) return error.ConnectionClosed;
                filled += n;
            } else {
                var reader = self.stream.reader(self.io, &.{});
                var vec = [_][]u8{self.buf[0..]};
                const n = reader.interface.readVec(&vec) catch |err| switch (err) {
                    error.EndOfStream => return error.ConnectionClosed,
                    else => {
                        if (reader.err) |net_err| return net_err;
                        return err;
                    },
                };
                if (n == 0) return error.ConnectionClosed;
                self.len = n;
            }
        }
    }

    fn readFrameHeader(self: *BufferedReader) !FrameHeader {
        var raw: [14]u8 = undefined;
        try self.readExact(raw[0..2]);

        const b0 = raw[0];
        const b1 = raw[1];
        if ((b0 & 0x70) != 0) return error.InvalidFrame;

        const fin = (b0 & 0x80) != 0;
        const opcode: Opcode = @enumFromInt(@as(u4, @truncate(b0 & 0x0F)));
        const masked = (b1 & 0x80) != 0;
        const len7: u8 = b1 & 0x7F;

        var pos: usize = 2;
        var payload_len: u64 = len7;
        if (len7 == 126) {
            try self.readExact(raw[pos..][0..2]);
            payload_len = std.mem.readInt(u16, raw[pos..][0..2], .big);
            pos += 2;
        } else if (len7 == 127) {
            try self.readExact(raw[pos..][0..8]);
            payload_len = std.mem.readInt(u64, raw[pos..][0..8], .big);
            if ((payload_len & (@as(u64, 1) << 63)) != 0) return error.InvalidFrame;
            pos += 8;
        }

        var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
        if (masked) {
            try self.readExact(&mask_key);
            pos += 4;
        }

        return .{
            .fin = fin,
            .opcode = opcode,
            .masked = masked,
            .payload_len = payload_len,
            .mask_key = mask_key,
            .header_len = pos,
        };
    }
};

fn configureWsSockets(client_stream: std.Io.net.Stream, unix_stream: std.Io.net.Stream) void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;

    const cfd = client_stream.socket.handle;
    const rcv_tv = std.posix.timeval{ .sec = @intCast(ws_recv_timeout_sec), .usec = 0 };
    std.posix.setsockopt(cfd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&rcv_tv)) catch {};
    const snd_tv = std.posix.timeval{ .sec = @intCast(ws_send_timeout_sec), .usec = 0 };
    std.posix.setsockopt(cfd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&snd_tv)) catch {};

    const one: c_int = 1;
    std.posix.setsockopt(cfd, std.posix.SOL.SOCKET, std.posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};
    std.posix.setsockopt(cfd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};

    const ufd = unix_stream.socket.handle;
    std.posix.setsockopt(ufd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&snd_tv)) catch {};
}

const BridgeState = struct {
    io: std.Io,
    client_stream: std.Io.net.Stream,
    unix_stream: std.Io.net.Stream,
    write_mutex: std.Io.Mutex = .init,
    closed: std.atomic.Value(bool) = .init(false),

    fn shutdownBoth(self: *BridgeState) void {
        self.closed.store(true, .release);
        self.unix_stream.shutdown(self.io, .both) catch {};
        self.client_stream.shutdown(self.io, .both) catch {};
    }

    fn sendCloseOnce(self: *BridgeState, payload: []const u8) void {
        if (!self.closed.swap(true, .acq_rel)) {
            writeServerFrame(self.io, self.client_stream, &self.write_mutex, true, .close, payload) catch {};
        }
    }
};

/// Thread 2: reads raw RFB chunks (up to 32 KB) from Unix socket -> unmasked WS binary frames.
/// Also sends periodic 25s WebSocket ping keepalive frames under `write_mutex`.
fn rfbToWsLoop(state: *BridgeState) void {
    var chunk_buf: [rfb_chunk_size]u8 = undefined;
    var last_ping_ms = std.Io.Clock.awake.now(state.io).toMilliseconds();

    while (!state.closed.load(.acquire)) {
        const now_ms = std.Io.Clock.awake.now(state.io).toMilliseconds();
        const elapsed = now_ms - last_ping_ms;
        if (elapsed >= ws_ping_interval_ms) {
            writeServerFrame(state.io, state.client_stream, &state.write_mutex, true, .ping, &.{}) catch {
                state.shutdownBoth();
                return;
            };
            last_ping_ms = now_ms;
        }

        const wait_ms: i32 = @intCast(@max(@as(i64, 50), @min(ws_ping_interval_ms - (now_ms - last_ping_ms), 25_000)));
        var pfd = [_]std.posix.pollfd{.{
            .fd = state.unix_stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};

        const ready = std.posix.poll(&pfd, wait_ms) catch {
            if (state.closed.load(.acquire)) return;
            continue;
        };

        if (state.closed.load(.acquire)) return;
        if (ready == 0) continue;

        if ((pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) {
            break;
        }

        if ((pfd[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP)) != 0) {
            var reader = state.unix_stream.reader(state.io, &.{});
            var vec = [_][]u8{chunk_buf[0..]};
            const n = reader.interface.readVec(&vec) catch {
                break;
            };
            if (n == 0) break;

            writeServerFrame(
                state.io,
                state.client_stream,
                &state.write_mutex,
                true,
                .binary,
                chunk_buf[0..n],
            ) catch {
                state.shutdownBoth();
                return;
            };
        }
    }

    // Unix socket closed/errored: notify WS client and unblock WS reader thread.
    const normal_close = [_]u8{ 0x03, 0xE8 }; // 1000 Normal Closure
    state.sendCloseOnce(&normal_close);
    state.shutdownBoth();
}

/// Thread 1: reads masked RFC 6455 frames from client -> raw RFB bytes to Unix socket.
fn wsToRfbLoop(state: *BridgeState, initial_bytes: []const u8) void {
    var reader = BufferedReader.init(state.io, state.client_stream, initial_bytes);
    var chunk_buf: [16384]u8 = undefined;
    var control_buf: [125]u8 = undefined;
    var in_fragment = false;

    while (!state.closed.load(.acquire)) {
        const hdr = reader.readFrameHeader() catch break;
        if (!hdr.masked) break;
        if (hdr.payload_len > max_frame_payload) break;

        switch (hdr.opcode) {
            .binary => {
                if (in_fragment) break;
                in_fragment = !hdr.fin;
                streamPayloadToUnix(&reader, state.io, state.unix_stream, hdr, &chunk_buf) catch break;
            },
            .continuation => {
                if (!in_fragment) break;
                if (hdr.fin) in_fragment = false;
                streamPayloadToUnix(&reader, state.io, state.unix_stream, hdr, &chunk_buf) catch break;
            },
            .text => {
                // RFB is binary, but if a client sends a text frame discard/reject cleanly.
                break;
            },
            .ping => {
                if (!hdr.fin or hdr.payload_len > 125) break;
                const plen: usize = @intCast(hdr.payload_len);
                if (plen > 0) {
                    reader.readExact(control_buf[0..plen]) catch break;
                    applyMask(control_buf[0..plen], hdr.mask_key);
                }
                writeServerFrame(
                    state.io,
                    state.client_stream,
                    &state.write_mutex,
                    true,
                    .pong,
                    control_buf[0..plen],
                ) catch break;
            },
            .pong => {
                if (!hdr.fin or hdr.payload_len > 125) break;
                const plen: usize = @intCast(hdr.payload_len);
                if (plen > 0) {
                    reader.readExact(control_buf[0..plen]) catch break;
                }
            },
            .close => {
                if (!hdr.fin or hdr.payload_len > 125) break;
                const plen: usize = @intCast(hdr.payload_len);
                if (plen > 0) {
                    reader.readExact(control_buf[0..plen]) catch {};
                    applyMask(control_buf[0..plen], hdr.mask_key);
                }
                // Echo close code (first 2 bytes if present)
                const echo = if (plen >= 2) control_buf[0..2] else control_buf[0..0];
                state.sendCloseOnce(echo);
                break;
            },
            _ => break,
        }
    }

    state.shutdownBoth();
}

fn streamPayloadToUnix(
    reader: *BufferedReader,
    io: std.Io,
    unix_stream: std.Io.net.Stream,
    hdr: FrameHeader,
    chunk_buf: []u8,
) !void {
    var remaining: u64 = hdr.payload_len;
    var offset: u64 = 0;

    while (remaining > 0) {
        const take: usize = @intCast(@min(remaining, @as(u64, chunk_buf.len)));
        try reader.readExact(chunk_buf[0..take]);
        applyMaskOffset(chunk_buf[0..take], hdr.mask_key, offset);
        try writeStreamAll(io, unix_stream, chunk_buf[0..take]);
        remaining -= take;
        offset += take;
    }
}

/// Runs a full bidirectional WebSocket <-> RFB Unix socket bridge until either side disconnects.
/// Both threads are joined cleanly before returning.
pub fn bridgeToUnixSocket(
    io: std.Io,
    client_stream: std.Io.net.Stream,
    unix_stream: std.Io.net.Stream,
    initial_bytes: []const u8,
) void {
    configureWsSockets(client_stream, unix_stream);

    var state = BridgeState{
        .io = io,
        .client_stream = client_stream,
        .unix_stream = unix_stream,
    };

    const rfb_thread = std.Thread.spawn(.{}, rfbToWsLoop, .{&state}) catch {
        state.shutdownBoth();
        return;
    };

    wsToRfbLoop(&state, initial_bytes);
    rfb_thread.join();
}

// ── Tests ────────────────────────────────────────────────────────────────────

test "computeAcceptKey matches RFC 6455 official vector" {
    var buf: [28]u8 = undefined;
    const accept = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==", &buf);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept);
}

test "headerContainsToken handles case-insensitivity and comma lists" {
    try std.testing.expect(headerContainsToken("keep-alive, Upgrade", "upgrade"));
    try std.testing.expect(headerContainsToken("binary, base64", "binary"));
    try std.testing.expect(headerContainsToken("BINARY", "binary"));
    try std.testing.expect(!headerContainsToken("binary-extra", "binary"));
    try std.testing.expect(!headerContainsToken("", "binary"));
}

test "encodeFrameAlloc and decodeFrameHeader round-trip 7-bit, 16-bit, and masked payloads" {
    const mask = [4]u8{ 0x37, 0xfa, 0x21, 0x3d };

    // 7-bit masked binary frame
    const payload1 = "RFB 003.008\n";
    const frame1 = try encodeFrameAlloc(std.testing.allocator, true, .binary, payload1, mask);
    defer std.testing.allocator.free(frame1);

    const hdr1 = (try decodeFrameHeader(frame1)).?;
    try std.testing.expect(hdr1.fin);
    try std.testing.expectEqual(Opcode.binary, hdr1.opcode);
    try std.testing.expect(hdr1.masked);
    try std.testing.expectEqual(@as(u64, payload1.len), hdr1.payload_len);
    try std.testing.expectEqualSlices(u8, &mask, &hdr1.mask_key);

    // Unmask in two chunks using applyMaskOffset to verify streaming mask correctness
    const decoded1 = try std.testing.allocator.dupe(u8, frame1[hdr1.header_len..]);
    defer std.testing.allocator.free(decoded1);
    applyMaskOffset(decoded1[0..5], hdr1.mask_key, 0);
    applyMaskOffset(decoded1[5..], hdr1.mask_key, 5);
    try std.testing.expectEqualStrings(payload1, decoded1);

    // 16-bit unmasked server frame (300 bytes)
    var payload2: [300]u8 = undefined;
    for (&payload2, 0..) |*b, i| b.* = @truncate(i);
    const frame2 = try encodeFrameAlloc(std.testing.allocator, false, .binary, &payload2, null);
    defer std.testing.allocator.free(frame2);

    const hdr2 = (try decodeFrameHeader(frame2)).?;
    try std.testing.expect(!hdr2.fin);
    try std.testing.expectEqual(Opcode.binary, hdr2.opcode);
    try std.testing.expect(!hdr2.masked);
    try std.testing.expectEqual(@as(u64, 300), hdr2.payload_len);
    try std.testing.expectEqual(@as(usize, 4), hdr2.header_len);
    try std.testing.expectEqualSlices(u8, &payload2, frame2[hdr2.header_len..]);
}

test "decodeFrameHeader rejects non-zero RSV bits and invalid 64-bit MSB" {
    // RSV1 set
    try std.testing.expectError(error.InvalidFrame, decodeFrameHeader(&.{ 0xC2, 0x00 }));
    // 64-bit length with MSB = 1
    try std.testing.expectError(
        error.InvalidFrame,
        decodeFrameHeader(&.{ 0x82, 127, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 }),
    );
    // Incomplete header returns null
    try std.testing.expect((try decodeFrameHeader(&.{0x82})) == null);
    try std.testing.expect((try decodeFrameHeader(&.{ 0x82, 126, 0x01 })) == null);
}
