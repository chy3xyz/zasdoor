//! Command Bus - typed commands dispatched onto the event store.
//!
//! A command is an *intent* (user.registered, user.name_changed, ...). The bus
//! turns it into an immutable event append guarded by optimistic concurrency:
//! it reads the aggregate's currentVersion, appends at that version, and on a
//! VersionConflict retries once with the freshly observed version. This keeps
//! handlers simple (they only build a payload) while still rejecting stale
//! writes deterministically.

const std = @import("std");
const service = @import("service.zig");
const persist = @import("persistence.zig");

pub const EventService = service.EventService;

/// Result of a successful dispatch.
pub const DispatchResult = struct {
    event_id: i64,
    version: i64,
    /// true when the append had to be retried after a VersionConflict.
    retried: bool,
};

/// A command targeting one aggregate: the event type to append plus its JSON
/// payload, attributed to an actor.
pub const Command = struct {
    tenant_id: i64,
    aggregate_type: []const u8,
    aggregate_id: []const u8,
    event_type: []const u8,
    payload: []const u8,
    actor_id: i64,

    pub fn init(
        tenant_id: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        event_type: []const u8,
        payload: []const u8,
        actor_id: i64,
    ) Command {
        return .{
            .tenant_id = tenant_id,
            .aggregate_type = aggregate_type,
            .aggregate_id = aggregate_id,
            .event_type = event_type,
            .payload = payload,
            .actor_id = actor_id,
        };
    }
};

/// Stateless command bus. Holds no mutable state; safe to share across
/// requests as long as the underlying EventService is.
pub const CommandBus = struct {
    /// Dispatch a single command. Reads the stream version, appends the event
    /// at that version, and retries once on VersionConflict (re-reading the
    /// version before the second attempt).
    pub fn dispatch(
        self: *CommandBus,
        event_svc: *EventService,
        tenant: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        event_type: []const u8,
        payload: []const u8,
        actor: i64,
    ) !DispatchResult {
        const expected = event_svc.store.currentVersion(aggregate_type, aggregate_id) catch 0;
        return self.dispatchAtVersion(event_svc, tenant, aggregate_type, aggregate_id, event_type, payload, actor, expected);
    }

    /// Like `dispatch`, but starts from a caller-supplied expected version.
    /// Useful when the caller already observed the stream version, and it
    /// makes the OCC retry path directly testable.
    pub fn dispatchAtVersion(
        self: *CommandBus,
        event_svc: *EventService,
        tenant: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        event_type: []const u8,
        payload: []const u8,
        actor: i64,
        observed_version: i64,
    ) !DispatchResult {
        _ = self;
        var expected = observed_version;
        var attempt: u8 = 0;
        while (attempt < 2) : (attempt += 1) {
            const id = event_svc.append(
                tenant,
                aggregate_type,
                aggregate_id,
                expected,
                event_type,
                payload,
                actor,
            ) catch |err| switch (err) {
                error.VersionConflict => {
                    if (attempt == 1) return error.VersionConflict;
                    expected = event_svc.store.currentVersion(aggregate_type, aggregate_id) catch 0;
                    continue;
                },
                else => return err,
            };
            return .{ .event_id = id, .version = expected + 1, .retried = attempt == 1 };
        }
        return error.VersionConflict;
    }

    /// Convenience overload for callers that already have a Command value.
    pub fn dispatchCommand(self: *CommandBus, event_svc: *EventService, cmd: Command) !DispatchResult {
        return self.dispatch(
            event_svc,
            cmd.tenant_id,
            cmd.aggregate_type,
            cmd.aggregate_id,
            cmd.event_type,
            cmd.payload,
            cmd.actor_id,
        );
    }
};

/// A typed command for the `user` aggregate. Payload builders below produce
/// JSON strings; the service layer can hand the result to CommandBus.dispatch.
pub const UserCommand = struct {
    pub const aggregate_type = "user";

    tenant_id: i64,
    user_id: []const u8,
    event_type: []const u8,
    payload: []const u8,
    actor_id: i64,

    pub fn init(tenant_id: i64, user_id: []const u8, event_type: []const u8, payload: []const u8, actor_id: i64) UserCommand {
        return .{ .tenant_id = tenant_id, .user_id = user_id, .event_type = event_type, .payload = payload, .actor_id = actor_id };
    }

    /// Convert into the generic Command understood by CommandBus.
    pub fn command(self: UserCommand) Command {
        return Command.init(self.tenant_id, aggregate_type, self.user_id, self.event_type, self.payload, self.actor_id);
    }

    pub fn dispatch(self: UserCommand, bus: *CommandBus, event_svc: *EventService) !DispatchResult {
        return bus.dispatchCommand(event_svc, self.command());
    }

    // ---- payload builders (return owned JSON, free with allocator.free) ----

    pub fn registeredPayload(allocator: std.mem.Allocator, name: []const u8, email: []const u8) ![]const u8 {
        return std.fmt.allocPrint(
            allocator,
            "{{\"name\":\"{s}\",\"email\":\"{s}\"}}",
            .{ name, email },
        );
    }

    pub fn nameChangedPayload(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
        return std.fmt.allocPrint(allocator, "{{\"name\":\"{s}\"}}", .{name});
    }

    pub fn verifiedPayload() []const u8 {
        return "{}";
    }

    pub fn disabledPayload(allocator: std.mem.Allocator, disabled: bool) ![]const u8 {
        return std.fmt.allocPrint(allocator, "{{\"disabled\":{s}}}", .{if (disabled) "true" else "false"});
    }
};

test "command bus appends and retries once on version conflict" {
    const allocator = std.testing.allocator;
    // In-memory event store over zent's sqlite driver.
    const zent = @import("zent");
    _ = zent;
    const db_mod = @import("../../db.zig");
    const schema = @import("../../schema.zig");
    const epersist = @import("persistence.zig");
    var env = try db_mod.StoreEnv(schema.infos, .{epersist.infos}).open(allocator, .sqlite, ":memory:");
    defer env.deinit();
    var store = persist.EventStore.init(allocator, env.client);
    var svc = EventService.init(allocator, std.testing.io, &store, &.{});
    var bus = CommandBus{};

    const r1 = try bus.dispatch(&svc, 1, "user", "u1", "user.registered", "{\"name\":\"A\"}", 7);
    try std.testing.expectEqual(@as(i64, 1), r1.version);
    try std.testing.expect(!r1.retried);

    // Simulate a stale observed version (a concurrent writer added event 2):
    // dispatchAtVersion must hit VersionConflict, re-read v2, and retry at v3.
    _ = try store.appendNew(1, "user", "u1", "user.touched", "{}", 7, 100);
    const r2 = try bus.dispatchAtVersion(&svc, 1, "user", "u1", "user.name_changed", "{\"name\":\"B\"}", 7, 1);
    try std.testing.expectEqual(@as(i64, 3), r2.version);
    try std.testing.expect(r2.retried);

    const stream = try store.streamOf("user", "u1");
    defer {
        for (stream) |row| row.free(allocator);
        allocator.free(stream);
    }
    try std.testing.expectEqual(@as(usize, 3), stream.len);
    try std.testing.expectEqualStrings("user.name_changed", stream[2].event_type);

    // With no concurrent writer, a normal dispatch needs no retry.
    const r3 = try bus.dispatch(&svc, 1, "user", "u1", "user.verified", "{}", 7);
    try std.testing.expectEqual(@as(i64, 4), r3.version);
    try std.testing.expect(!r3.retried);
}
