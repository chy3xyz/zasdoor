//! Database store lifecycle: open driver (sqlite | postgres) → migrate
//! schema-as-code → make zent client. Driver choice is driven by config
//! at runtime so the same binary works against a local sqlite file or a
//! production Postgres instance.
//!
//! SQLite keeps a single connection (the driver serialises access with its own
//! mutex) and enables WAL journal mode before running migrations. PostgreSQL
//! is fronted by zent's `ConnPool`: a raw `PostgresDriver`
//! is not safe to share between HTTP threads, and the pool borrows one
//! connection per statement/transaction while keeping the same `Driver`
//! surface for the generated client.

const std = @import("std");
const zent = @import("zent");

pub const DriverKind = enum {
    sqlite,
    postgres,
};

pub const PgPool = zent.sql_pool.ConnPool(zent.sql_postgres.PostgresDriver);
pub const PgPoolBridge = zent.sql_pool_metrics.Bridge;

const PgConnectCtx = struct {
    dsn: []u8,
};

fn connectPg(ctx: ?*anyopaque, allocator: std.mem.Allocator) anyerror!zent.sql_postgres.PostgresDriver {
    const c: *PgConnectCtx = @ptrCast(@alignCast(ctx orelse return error.InvalidPgConnectContext));
    return zent.sql_postgres.PostgresDriver.connect(allocator, c.dsn);
}

/// RAII wrapper over the shared zent store: owns the driver/pool, migrates each
/// schema group (small comptime graphs — zent's migration generator has a
/// per-call branch quota), and exposes one type-safe client for all tables.
///
/// The driver/pool lives on the heap: `makeClient` captures `driver.asDriver()`
/// which is a pointer, so the driver must outlive `open`'s frame (a value
/// copy of `Self` is returned). Heap allocation keeps that pointer stable.
pub fn StoreEnv(comptime ClientInfos: anytype, comptime MigrateGroups: anytype) type {
    return struct {
        allocator: std.mem.Allocator,
        kind: DriverKind,
        sqlite: ?*zent.sql_sqlite.SQLiteDriver = null,
        pg_pool: ?*PgPool = null,
        pg_bridge: ?*PgPoolBridge = null,
        pg_ctx: ?*PgConnectCtx = null,
        client: zent.codegen.client.Client(ClientInfos),

        const Self = @This();

        pub fn open(allocator: std.mem.Allocator, kind: DriverKind, dsn: []const u8) !Self {
            var self: Self = .{
                .allocator = allocator,
                .kind = kind,
                .client = undefined,
            };
            switch (kind) {
                .sqlite => {
                    const driver = try allocator.create(zent.sql_sqlite.SQLiteDriver);
                    errdefer allocator.destroy(driver);
                    driver.* = try zent.sql_sqlite.SQLiteDriver.open(allocator, dsn);
                    errdefer driver.close();
                    _ = try driver.exec("PRAGMA journal_mode=WAL;", &.{});
                    inline for (MigrateGroups) |gi| {
                        try zent.sql_schema.migrateSchema(allocator, driver.asDriver(), gi);
                    }
                    self.sqlite = driver;
                    self.client = zent.codegen.client.makeClient(ClientInfos, allocator, driver.asDriver());
                },
                .postgres => {
                    // Keep the DSN alive for the lifetime of the pool: connectCtx
                    // is called lazily when the pool opens replacement connections.
                    const dsn_copy = try allocator.dupe(u8, dsn);
                    errdefer allocator.free(dsn_copy);
                    const ctx = try allocator.create(PgConnectCtx);
                    errdefer allocator.destroy(ctx);
                    ctx.* = .{ .dsn = dsn_copy };

                    const pool = try allocator.create(PgPool);
                    errdefer allocator.destroy(pool);
                    const bridge = try allocator.create(PgPoolBridge);
                    errdefer allocator.destroy(bridge);
                    bridge.* = .{};
                    var opts = PgPool.Options.productionRecommended();
                    opts.connect_ctx = ctx;
                    opts.connectCtx = connectPg;
                    opts.metrics = bridge.metrics(PgPool.Metrics);
                    opts.slow_query_threshold_ms = 500;
                    pool.* = try PgPool.init(allocator, opts);
                    errdefer pool.deinit();

                    // Run migrations on one checked-out lease rather than paying a
                    // borrow + health-check ping per DDL statement.
                    var lease = try pool.lease();
                    defer lease.release();
                    inline for (MigrateGroups) |gi| {
                        try zent.sql_schema.migrateSchema(allocator, lease.asDriver(), gi);
                    }

                    self.pg_ctx = ctx;
                    self.pg_pool = pool;
                    self.pg_bridge = bridge;
                    self.client = zent.codegen.client.makeClient(ClientInfos, allocator, pool.asDriver());
                },
            }
            return self;
        }

        /// Lightweight connectivity probe for readiness checks.
        pub fn ping(self: *Self) !void {
            return self.client.driver.ping();
        }

        pub fn deinit(self: *Self) void {
            switch (self.kind) {
                .sqlite => {
                    if (self.sqlite) |d| {
                        d.close();
                        self.allocator.destroy(d);
                    }
                },
                .postgres => {
                    if (self.pg_pool) |p| {
                        p.deinit();
                        self.allocator.destroy(p);
                    }
                    // Destroy after the pool: pool metrics callbacks point at bridge.
                    if (self.pg_bridge) |b| {
                        self.allocator.destroy(b);
                    }
                    if (self.pg_ctx) |c| {
                        self.allocator.free(c.dsn);
                        self.allocator.destroy(c);
                    }
                },
            }
            self.* = undefined;
        }
    };
}
