//! Lightweight OTLP/HTTP JSON span exporter.
//!
//! Emits one minimal span per request (trace id from zmodu tracing, duration,
//! method, status) to a collector. Export failures are logged only.
const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;

pub const Config = struct {
    endpoint: []const u8,
    service_name: []const u8 = "zasdoor",
};

pub const Exporter = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: Config,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, cfg: Config) Exporter {
        return .{ .allocator = allocator, .io = io, .cfg = cfg };
    }

    pub fn exportSpan(self: *Exporter, trace_id: []const u8, method: []const u8, path: []const u8, status: u16, duration_us: u64) void {
        if (self.cfg.endpoint.len == 0) return;
        const a = self.allocator;
        const payload = buildPayload(a, self.cfg.service_name, trace_id, method, path, status, duration_us) catch return;
        defer a.free(payload);
        self.post(payload) catch |err| {
            std.log.debug("[otlp] export failed: {s}", .{@errorName(err)});
        };
    }

    fn post(self: *Exporter, body: []const u8) !void {
        var client = http.HttpClient.init(self.allocator, self.io, 4, 2000);
        defer client.deinit();
        var req = http.HttpClient.HttpRequest.init(self.allocator, "POST", self.cfg.endpoint);
        defer req.deinit();
        try req.setHeader("Content-Type", "application/json");
        try req.setBody(body);
        var resp = client.request(req) catch return error.SendFailed;
        defer resp.deinit();
    }
};

fn buildPayload(a: std.mem.Allocator, service: []const u8, trace_id: []const u8, method: []const u8, path: []const u8, status: u16, duration_us: u64) ![]u8 {
    return try std.fmt.allocPrint(a, "{{\"resourceSpans\":[{{\"resource\":{{\"attributes\":[{{\"key\":\"service.name\",\"value\":{{\"stringValue\":\"{s}\"}}}}]}},\"scopeSpans\":[{{\"spans\":[{{\"traceId\":\"{s}\",\"name\":\"{s} {s}\",\"kind\":2,\"attributes\":[{{\"key\":\"http.method\",\"value\":{{\"stringValue\":\"{s}\"}}}},{{\"key\":\"http.route\",\"value\":{{\"stringValue\":\"{s}\"}}}},{{\"key\":\"http.status_code\",\"value\":{{\"intValue\":\"{d}\"}}}}],\"duration\":\"{d}\"}}]}}]}}]}}", .{ service, trace_id, method, path, method, path, status, duration_us });
}

/// Middleware that exports a minimal span after each request.
pub fn middleware(exp: *Exporter) http.Middleware {
    const S = struct {
        var instance: *Exporter = undefined;
    };
    S.instance = exp;
    return .{
        .func = struct {
            fn mw_fn(ctx: *http.Context, next: http.HandlerFn, _: ?*anyopaque) anyerror!void {
                const trace_id = ctx.traceId() orelse "";
                const method = ctx.method.toString();
                const path = ctx.route_template orelse ctx.raw_path;
                next(ctx) catch |err| {
                    S.instance.exportSpan(trace_id, method, path, 500, 0);
                    return err;
                };
                S.instance.exportSpan(trace_id, method, path, ctx.status_code, 0);
            }
        }.mw_fn,
    };
}

test "otlp: empty endpoint is a no-op" {
    var exp = Exporter.init(std.testing.allocator, std.testing.io, .{ .endpoint = "" });
    exp.exportSpan("trace", "GET", "/ping", 200, 123);
}
