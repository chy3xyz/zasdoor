//! Lightweight access-log middleware.
//!
//! Stores recent request records in a preallocated ring buffer: no heap
//! allocation per request and no array shifting on eviction (unlike a growing
//! list with `orderedRemove(0)`). Request paths/methods/user-agents are copied
//! into fixed-size slots and truncated to fit; credentials are never recorded.

const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;

pub const AccessLog = struct {
    const method_cap = 16;
    const path_cap = 192;
    const ua_cap = 96;

    pub const Entry = struct {
        timestamp: i64 = 0,
        method_len: usize = 0,
        path_len: usize = 0,
        ua_len: usize = 0,
        method: [method_cap]u8 = @splat(0),
        path: [path_cap]u8 = @splat(0),
        user_agent: [ua_cap]u8 = @splat(0),
        status: u16 = 0,
        duration_ms: u64 = 0,

        pub fn methodSlice(self: *const Entry) []const u8 {
            return self.method[0..self.method_len];
        }
        pub fn pathSlice(self: *const Entry) []const u8 {
            return self.path[0..self.path_len];
        }
        pub fn userAgentSlice(self: *const Entry) []const u8 {
            return self.user_agent[0..self.ua_len];
        }
    };

    io: std.Io,
    allocator: std.mem.Allocator,
    entries: []Entry,
    max_entries: usize,
    write_index: usize = 0,
    count_now: usize = 0,
    mutex: std.Io.Mutex = .init,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, max_entries: usize) !AccessLog {
        const entries = try allocator.alloc(Entry, max_entries);
        return .{
            .io = io,
            .allocator = allocator,
            .entries = entries,
            .max_entries = max_entries,
        };
    }

    pub fn deinit(self: *AccessLog) void {
        self.allocator.free(self.entries);
        self.* = undefined;
    }

    fn copyTruncated(dst: []u8, src: []const u8) usize {
        const n = @min(dst.len, src.len);
        @memcpy(dst[0..n], src[0..n]);
        return n;
    }

    fn record(
        self: *AccessLog,
        timestamp: i64,
        method: []const u8,
        path: []const u8,
        user_agent: ?[]const u8,
        status: u16,
        duration_ms: u64,
    ) void {
        if (self.max_entries == 0) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const slot = &self.entries[self.write_index];
        slot.* = .{
            .timestamp = timestamp,
            .status = status,
            .duration_ms = duration_ms,
        };
        slot.method_len = copyTruncated(&slot.method, method);
        slot.path_len = copyTruncated(&slot.path, path);
        if (user_agent) |ua| slot.ua_len = copyTruncated(&slot.user_agent, ua);

        self.write_index = (self.write_index + 1) % self.max_entries;
        if (self.count_now < self.max_entries) self.count_now += 1;
    }

    pub fn count(self: *AccessLog) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.count_now;
    }

    pub fn middleware(self: *AccessLog) http.Middleware {
        return .{
            .func = struct {
                fn mw_fn(ctx: *http.Context, next: http.HandlerFn, user_data: ?*anyopaque) anyerror!void {
                    const log: *AccessLog = @ptrCast(@alignCast(user_data orelse return error.InternalError));
                    const start_ns: ?i64 = if (ctx.io != null) zmodu.time.monotonicNow() else null;
                    const method = ctx.method.toString();
                    const path = ctx.route_template orelse ctx.raw_path;
                    const ua = ctx.header("user-agent");

                    next(ctx) catch |err| {
                        log.record(
                            if (ctx.io) |io| zmodu.time.wallClockSeconds(io) else 0,
                            method,
                            path,
                            ua,
                            500,
                            elapsedMs(start_ns),
                        );
                        return err;
                    };
                    log.record(
                        if (ctx.io) |io| zmodu.time.wallClockSeconds(io) else 0,
                        method,
                        path,
                        ua,
                        ctx.status_code,
                        elapsedMs(start_ns),
                    );
                }
            }.mw_fn,
            .user_data = self,
        };
    }

    fn elapsedMs(start_ns: ?i64) u64 {
        const start = start_ns orelse return 0;
        const end = zmodu.time.monotonicNow();
        if (end <= start) return 0;
        return @intCast(@divTrunc(end - start, std.time.ns_per_ms));
    }
};
