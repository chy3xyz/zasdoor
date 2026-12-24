//! Lightweight non-blocking OTLP/HTTP JSON span exporter.
//!
//! Emits one minimal span per request (trace id from zmodu tracing, real
//! microsecond duration, method, route, status) to a collector over an
//! asynchronous bounded queue so slow/down collectors never block HTTP
//! request latency. Strings are strictly JSON-escaped before serialization.
const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;

pub const Config = struct {
    endpoint: []const u8,
    service_name: []const u8 = "zasdoor",
};

const QUEUE_CAPACITY: usize = 512;

const SpanItem = struct {
    trace_id: []u8,
    method: []u8,
    path: []u8,
    status: u16,
    duration_us: u64,

    fn deinit(self: SpanItem, a: std.mem.Allocator) void {
        a.free(self.trace_id);
        a.free(self.method);
        a.free(self.path);
    }
};

pub const Exporter = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: Config,
    mutex: std.Io.Mutex = .init,
    ring: [QUEUE_CAPACITY]?SpanItem = @splat(null),
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    dropped: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, cfg: Config) Exporter {
        return .{ .allocator = allocator, .io = io, .cfg = cfg };
    }

    /// Start the background export worker when an OTLP endpoint is configured.
    /// No thread is spawned when `endpoint` is empty.
    pub fn start(self: *Exporter) !void {
        if (self.cfg.endpoint.len == 0) return;
        if (self.running.load(.monotonic)) return;
        self.running.store(true, .monotonic);
        self.thread = try std.Thread.spawn(.{}, workerLoop, .{self});
    }

    pub fn stop(self: *Exporter) void {
        self.running.store(false, .monotonic);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        // Release any unexported spans remaining in the queue.
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (self.count > 0) {
            if (self.ring[self.head]) |item| {
                item.deinit(self.allocator);
                self.ring[self.head] = null;
            }
            self.head = (self.head + 1) % QUEUE_CAPACITY;
            self.count -= 1;
        }
    }

    pub fn deinit(self: *Exporter) void {
        self.stop();
    }

    /// Enqueue a span for asynchronous export without blocking the HTTP thread.
    /// Drops the span if the bounded queue is full or allocation fails.
    pub fn exportSpan(self: *Exporter, trace_id: []const u8, method: []const u8, path: []const u8, status: u16, duration_us: u64) void {
        if (self.cfg.endpoint.len == 0) return;
        const a = self.allocator;
        const tid_copy = a.dupe(u8, trace_id) catch {
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        };
        const method_copy = a.dupe(u8, method) catch {
            a.free(tid_copy);
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        };
        const path_copy = a.dupe(u8, path) catch {
            a.free(tid_copy);
            a.free(method_copy);
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        };
        const item = SpanItem{
            .trace_id = tid_copy,
            .method = method_copy,
            .path = path_copy,
            .status = status,
            .duration_us = duration_us,
        };

        self.mutex.lockUncancelable(self.io);
        if (self.count >= QUEUE_CAPACITY) {
            self.mutex.unlock(self.io);
            item.deinit(a);
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        }
        self.ring[self.tail] = item;
        self.tail = (self.tail + 1) % QUEUE_CAPACITY;
        self.count += 1;
        self.mutex.unlock(self.io);
    }

    fn popOne(self: *Exporter) ?SpanItem {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.count == 0) return null;
        const item = self.ring[self.head];
        self.ring[self.head] = null;
        self.head = (self.head + 1) % QUEUE_CAPACITY;
        self.count -= 1;
        return item;
    }

    fn workerLoop(self: *Exporter) void {
        // Reuse a single HttpClient across spans on the background worker.
        var client = http.HttpClient.init(self.allocator, self.io, 4, 1000);
        defer client.deinit();
        while (self.running.load(.monotonic)) {
            if (self.popOne()) |item| {
                defer item.deinit(self.allocator);
                const payload = buildPayload(
                    self.allocator,
                    self.cfg.service_name,
                    item.trace_id,
                    item.method,
                    item.path,
                    item.status,
                    item.duration_us,
                ) catch continue;
                defer self.allocator.free(payload);
                self.post(&client, payload) catch |err| {
                    std.log.debug("[otlp] export failed: {s}", .{@errorName(err)});
                };
            } else {
                std.Io.sleep(self.io, std.Io.Duration.fromMilliseconds(25), .real) catch {};
            }
        }
    }

    fn post(self: *Exporter, client: *http.HttpClient, body: []const u8) !void {
        var req = http.HttpClient.HttpRequest.init(self.allocator, "POST", self.cfg.endpoint);
        defer req.deinit();
        try req.setHeader("Content-Type", "application/json");
        try req.setBody(body);
        var resp = client.request(req) catch return error.SendFailed;
        defer resp.deinit();
    }
};

/// Append `s` as a JSON string value content (escaped, without surrounding quotes).
fn appendJsonEscaped(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8) !void {
    const hex = "0123456789abcdef";
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(a, "\\\""),
            '\\' => try buf.appendSlice(a, "\\\\"),
            '\n' => try buf.appendSlice(a, "\\n"),
            '\r' => try buf.appendSlice(a, "\\r"),
            '\t' => try buf.appendSlice(a, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                try buf.appendSlice(a, &.{ '\\', 'u', '0', '0', hex[c >> 4], hex[c & 0x0f] });
            },
            else => try buf.append(a, c),
        }
    }
}

pub fn buildPayload(a: std.mem.Allocator, service: []const u8, trace_id: []const u8, method: []const u8, path: []const u8, status: u16, duration_us: u64) ![]u8 {
    var buf = std.ArrayList(u8).empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"");
    try appendJsonEscaped(&buf, a, service);
    try buf.appendSlice(a, "\"}}]},\"scopeSpans\":[{\"spans\":[{\"traceId\":\"");
    try appendJsonEscaped(&buf, a, trace_id);
    try buf.appendSlice(a, "\",\"name\":\"");
    try appendJsonEscaped(&buf, a, method);
    try buf.append(a, ' ');
    try appendJsonEscaped(&buf, a, path);
    try buf.appendSlice(a, "\",\"kind\":2,\"attributes\":[{\"key\":\"http.method\",\"value\":{\"stringValue\":\"");
    try appendJsonEscaped(&buf, a, method);
    try buf.appendSlice(a, "\"}},{\"key\":\"http.route\",\"value\":{\"stringValue\":\"");
    try appendJsonEscaped(&buf, a, path);
    try buf.appendSlice(a, "\"}},{\"key\":\"http.status_code\",\"value\":{\"intValue\":\"");
    try buf.print(a, "{d}", .{status});
    try buf.appendSlice(a, "\"}}],\"duration\":\"");
    try buf.print(a, "{d}", .{duration_us});
    try buf.appendSlice(a, "\"}]}]}]}");
    return buf.toOwnedSlice(a);
}

fn elapsedMicros(io: ?std.Io, start: ?std.Io.Timestamp) u64 {
    const i = io orelse return 0;
    const s = start orelse return 0;
    const end = std.Io.Timestamp.now(i, .awake);
    const diff_ns = end.nanoseconds - s.nanoseconds;
    if (diff_ns <= 0) return 0;
    return @intCast(@divTrunc(diff_ns, 1000));
}

/// Middleware that records real request latency and enqueues a minimal span
/// for non-blocking background OTLP export.
pub fn middleware(exp: *Exporter) http.Middleware {
    const S = struct {
        var instance: *Exporter = undefined;
    };
    S.instance = exp;
    return .{
        .func = struct {
            fn mw_fn(ctx: *http.Context, next: http.HandlerFn, _: ?*anyopaque) anyerror!void {
                const start_ts: ?std.Io.Timestamp = if (ctx.io) |io| std.Io.Timestamp.now(io, .awake) else null;
                const trace_id = ctx.traceId() orelse "";
                const method = ctx.method.toString();
                const path = ctx.route_template orelse ctx.raw_path;
                next(ctx) catch |err| {
                    S.instance.exportSpan(trace_id, method, path, 500, elapsedMicros(ctx.io, start_ts));
                    return err;
                };
                S.instance.exportSpan(trace_id, method, path, ctx.status_code, elapsedMicros(ctx.io, start_ts));
            }
        }.mw_fn,
    };
}

test "otlp: empty endpoint is a no-op" {
    var exp = Exporter.init(std.testing.allocator, std.testing.io, .{ .endpoint = "" });
    defer exp.deinit();
    try exp.start();
    exp.exportSpan("trace", "GET", "/ping", 200, 123);
    try std.testing.expectEqual(@as(usize, 0), exp.count);
}

test "otlp: buildPayload escapes quotes backslashes and control chars" {
    const payload = try buildPayload(std.testing.allocator, "zas\"door", "t\\1\n2", "GET", "/bad\"path\r\n", 404, 42);
    defer std.testing.allocator.free(payload);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, payload, .{});
    defer parsed.deinit();
    try std.testing.expect(std.mem.indexOf(u8, payload, "\\\"path\\r\\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\"duration\":\"42\"") != null);
}

test "otlp: non-blocking queue enqueues and cleans up on deinit" {
    var exp = Exporter.init(std.testing.allocator, std.testing.io, .{ .endpoint = "http://127.0.0.1:4318/v1/traces" });
    defer exp.deinit();
    exp.exportSpan("abc", "POST", "/api/v1/test", 201, 500);
    try std.testing.expectEqual(@as(usize, 1), exp.count);
}
