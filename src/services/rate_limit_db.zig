//! Shared, cross-instance rate limiter backed by the existing zent store.
//!
//! The counter table is declared here with its own schema graph (so it can be
//! migrated independently), but the application's single StoreEnv client is
//! the one that executes the queries. Lead wiring:
//!
//!   schema.zig:
//!     const rate_limit_db = @import("services/rate_limit_db.zig");
//!     // add rate_limit_db.infos to the migrateSchema group list
//!   main.zig:
//!     const rate_limit_db = @import("services/rate_limit_db.zig");
//!     var limiter_store = rate_limit_db.Store.init(allocator, store_env.client);
//!     try server.addMiddleware(rate_limit_db.shared("login", &limiter_store, 10, 60));
//!
//! All errors (including DB errors) are fail-closed: checkAndIncrement returns
//! false, and the middleware answers HTTP 429 rather than letting the request
//! through with an unknown counter state.

const std = @import("std");
const zent = @import("zent");
const zmodu = @import("zmodu");
const http = zmodu.http;

const field = zent.core.field;
const index = zent.core.index;
const Schema = zent.core.schema.Schema;

/// Rate-limit counter. The (scope, key) uniqueness is a composite unique index
/// so one row is shared by every instance for the same logical bucket.
pub const RateLimitCounter = Schema("RateLimitCounter", .{
    .fields = &.{
        field.String("scope").Default(""),
        // "key" is reserved on some SQL dialects; use rate_key.
        field.String("rate_key").Default(""),
        field.Int("window_start").Default(0),
        field.Int("count").Default(0),
    },
    .indexes = &.{
        index.Named("rate_limit_counter_scope_key", &.{ "scope", "rate_key" }).Unique(),
    },
    .mixins = &.{zent.core.mixin.TimeMixin},
});

/// Standalone graph for the rate-limit table (migration group passed to
/// db_mod.StoreEnv/zent.sql_schema.migrateSchema).
const graph = zent.codegen.graph.buildGraph(&.{RateLimitCounter});
pub const infos = graph.types;
pub const RateLimitCounterInfo = infos[0];

/// Application-wide client type (client from schema.zig), used by Store.
pub const Client = @import("../schema.zig").Client;

pub const Store = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) Store {
        return .{ .allocator = allocator, .client = client };
    }

    /// Atomically reserve one request in the current window.
    /// Returns true when the request is allowed (count <= max), false when the
    /// limit is exceeded. A window older than window_seconds is reset.
    ///
    /// One upsert statement does the whole check-and-increment (and resets an
    /// expired window) atomically, so there is no read-modify-write race and no
    /// per-request transaction round trip on the hot path.
    pub fn checkAndIncrement(
        self: *Store,
        scope: []const u8,
        key: []const u8,
        max: u32,
        window_seconds: i64,
        now: i64,
    ) !bool {
        return self.checkAndIncrementInner(scope, key, max, window_seconds, now) catch |err| {
            std.log.warn("[rate_limit_db] checkAndIncrement failed for {s}/{s}: {s} (fail-closed)", .{ scope, key, @errorName(err) });
            return false;
        };
    }

    fn checkAndIncrementInner(
        self: *Store,
        scope: []const u8,
        key: []const u8,
        max: u32,
        window_seconds: i64,
        now: i64,
    ) !bool {
        const upsert_sql =
            \\INSERT INTO "rate_limit_counter" ("scope", "rate_key", "window_start", "count")
            \\VALUES (?, ?, ?, 1)
            \\ON CONFLICT ("scope", "rate_key") DO UPDATE SET
            \\    "count" = CASE WHEN ? - "rate_limit_counter"."window_start" > ? THEN 1 ELSE "rate_limit_counter"."count" + 1 END,
            \\    "window_start" = CASE WHEN ? - "rate_limit_counter"."window_start" > ? THEN ? ELSE "rate_limit_counter"."window_start" END
            \\RETURNING "count"
        ;
        const driver = self.client.driver;
        const dialect = driver.dialect();
        var translated: ?[]u8 = null;
        defer if (translated) |sql_text| self.allocator.free(sql_text);
        const sql_text: []const u8 = if (dialect.kind() == .postgres) blk: {
            translated = try zent.sql_dialect.translatePlaceholdersAlloc(dialect, self.allocator, upsert_sql);
            break :blk translated.?;
        } else upsert_sql;

        const args = [_]zent.sql.Value{
            .{ .string = scope },
            .{ .string = key },
            .{ .int = now },
            .{ .int = now },
            .{ .int = window_seconds },
            .{ .int = now },
            .{ .int = window_seconds },
            .{ .int = now },
        };
        var rows = try driver.query(sql_text, &args);
        defer rows.deinit();
        const row = rows.next() orelse return error.RateLimitUpsertFailed;
        if (rows.nextError()) |err| return err;
        const count = row.getInt(0) orelse return error.RateLimitUpsertFailed;
        return count <= @as(i64, @intCast(max));
    }

    /// Cron sweep: delete counters whose window start is older than
    /// `older_than` seconds. Returns rows deleted; errors are swallowed (a
    /// purge failure must never break the caller).
    pub fn purgeExpired(self: *Store, now: i64, older_than: i64) !usize {
        const preds = self.client.rate_limit_counter.predicates;
        var d = self.client.rate_limit_counter.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.window_startLT(.{ .int = now - older_than })});
        const removed = try d.Exec();
        return removed;
    }
};

fn isHealthOrMetricsPath(path: []const u8) bool {
    const trimmed = std.mem.trimStart(u8, path, "/");
    return std.mem.eql(u8, trimmed, "health/live") or
        std.mem.eql(u8, trimmed, "api/v1/health/live") or
        std.mem.eql(u8, trimmed, "api/v1/health/ready") or
        std.mem.eql(u8, trimmed, "metrics");
}

/// Middleware that limits by client IP (X-Real-IP > X-Forwarded-For > remote),
/// namespaced by scope. Uses ctx.io wall clock; when ctx.io is absent the
/// request is rejected (fail-closed). DB errors also reject (429).
pub fn sharedWithTrust(scope: []const u8, store: *Store, max: u32, window_seconds: i64, trust_headers: bool) http.Middleware {
    const Config = struct {
        var scope_name: []const u8 = "";
        var limiter: *Store = undefined;
        var max_requests: u32 = 0;
        var window_secs: i64 = 0;
        var trust_fwd: bool = true;
    };
    Config.scope_name = scope;
    Config.limiter = store;
    Config.max_requests = max;
    Config.window_secs = window_seconds;
    Config.trust_fwd = trust_headers;

    return .{
        .func = struct {
            fn mw_fn(ctx: *http.Context, next: http.HandlerFn, _: ?*anyopaque) anyerror!void {
                const io = ctx.io orelse {
                    try ctx.sendErrorResponse(429, 429, "请求过于频繁，请稍后再试");
                    return;
                };
                if (isHealthOrMetricsPath(ctx.path)) {
                    try next(ctx);
                    return;
                }
                // When proxy headers are trusted, bucket by forwarded client IP
                // (falling back to the shared "unknown" bucket instead of
                // bypassing the limiter when the IP header is absent); when
                // untrusted, ignore client-supplied headers and enforce the
                // shared "direct" bucket so rate limiting stays active.
                const key = if (Config.trust_fwd) blk: {
                    const ip = http.RequestUtil.getRealIp(ctx);
                    if (ip.len == 0) break :blk "unknown";
                    break :blk ip;
                } else "direct";
                const now = zmodu.time.wallClockSeconds(io);
                const allowed = try Config.limiter.checkAndIncrement(Config.scope_name, key, Config.max_requests, Config.window_secs, now);
                if (!allowed) {
                    try ctx.sendErrorResponse(429, 429, "请求过于频繁，请稍后再试");
                    return;
                }
                try next(ctx);
            }
        }.mw_fn,
    };
}

// ── Tests ──────────────────────────────────────────────────────────────────

fn openRateLimitEnv(allocator: std.mem.Allocator) !@import("../db.zig").StoreEnv(@import("../schema.zig").infos, .{infos}) {
    return @import("../db.zig").StoreEnv(@import("../schema.zig").infos, .{infos}).open(allocator, .sqlite, ":memory:");
}

test "rate_limit_db: max=2 allows two then denies; window resets" {
    const allocator = std.testing.allocator;
    var env = try openRateLimitEnv(allocator);
    defer env.deinit();

    var store = Store.init(allocator, env.client);
    try std.testing.expect(try store.checkAndIncrement("test", "1.2.3.4", 2, 60, 1000));
    try std.testing.expect(try store.checkAndIncrement("test", "1.2.3.4", 2, 60, 1001));
    try std.testing.expect(!(try store.checkAndIncrement("test", "1.2.3.4", 2, 60, 1002)));
    try std.testing.expect(try store.checkAndIncrement("test", "1.2.3.4", 2, 60, 1062));
    try std.testing.expect(try store.checkAndIncrement("other", "1.2.3.4", 1, 60, 1000));
    try std.testing.expect(!(try store.checkAndIncrement("other", "1.2.3.4", 1, 60, 1001)));
    const removed = try store.purgeExpired(2000, 10);
    try std.testing.expect(removed > 0);
}

test "rate_limit_db: buckets are isolated by scope and key" {
    const allocator = std.testing.allocator;
    var env = try openRateLimitEnv(allocator);
    defer env.deinit();
    var store = Store.init(allocator, env.client);
    try std.testing.expect(try store.checkAndIncrement("login", "a", 1, 60, 1000));
    try std.testing.expect(!(try store.checkAndIncrement("login", "a", 1, 60, 1001)));
    try std.testing.expect(try store.checkAndIncrement("login", "b", 1, 60, 1001));
    try std.testing.expect(try store.checkAndIncrement("device", "a", 1, 60, 1001));
}
