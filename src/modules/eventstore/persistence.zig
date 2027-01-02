//! Persistence over the zent Client for the Event Store.
//! Append-only event stream with optimistic concurrency (aggregate_version).

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{ model.Event, model.EventPosition, model.ProjectionState });
pub const infos = graph.types;
pub const Client = schema.Client;
pub const EventInfo = infos[0];
pub const EventPositionInfo = infos[1];
pub const ProjectionStateInfo = infos[2];

pub const EventRow = struct {
    id: i64,
    tenant_id: i64,
    aggregate_type: []const u8,
    aggregate_id: []const u8,
    aggregate_version: i64,
    event_type: []const u8,
    payload: []const u8,
    metadata: []const u8,
    actor_id: i64,
    created_at: i64,

    pub fn free(self: EventRow, a: std.mem.Allocator) void {
        a.free(self.aggregate_type);
        a.free(self.aggregate_id);
        a.free(self.event_type);
        a.free(self.payload);
        a.free(self.metadata);
    }
};

pub const EventPositionRow = struct {
    id: i64,
    position_name: []const u8,
    last_sequence: i64,
    processed_at: i64,

    pub fn free(self: EventPositionRow, a: std.mem.Allocator) void {
        a.free(self.position_name);
    }
};

pub const EventStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) EventStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    fn dupEvent(self: *EventStore, e: anytype) !EventRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .aggregate_type = try self.allocator.dupe(u8, e.aggregate_type),
            .aggregate_id = try self.allocator.dupe(u8, e.aggregate_id),
            .aggregate_version = e.aggregate_version,
            .event_type = try self.allocator.dupe(u8, e.event_type),
            .payload = try self.allocator.dupe(u8, e.payload),
            .metadata = try self.allocator.dupe(u8, e.metadata),
            .actor_id = e.actor_id,
            .created_at = ts(e.created_at),
        };
    }

    /// Current aggregate version for a stream (0 when none exists).
    pub fn currentVersion(self: *EventStore, aggregate_type: []const u8, aggregate_id: []const u8) !i64 {
        const preds = self.client.event.predicates;
        return @intCast(try crud.count(self.client.event, .{
            zent.sql.And(
                &preds.aggregate_typeEQ(.{ .string = aggregate_type }),
                &preds.aggregate_idEQ(.{ .string = aggregate_id }),
            ),
        }));
    }

    /// Append an event to a stream with optimistic concurrency.
    /// expected_version is the version the caller observed; if it does not
    /// match the current stream version, the append is rejected (CONFLICT).
    pub fn append(
        self: *EventStore,
        tenant_id: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        expected_version: i64,
        event_type: []const u8,
        payload: []const u8,
        actor_id: i64,
        now: i64,
    ) !i64 {
        const cur = try self.currentVersion(aggregate_type, aggregate_id);
        if (cur != expected_version) return error.VersionConflict;
        return self.appendWithCurrent(tenant_id, aggregate_type, aggregate_id, cur, event_type, payload, actor_id, now);
    }

    fn appendWithCurrent(
        self: *EventStore,
        tenant_id: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        cur_version: i64,
        event_type: []const u8,
        payload: []const u8,
        actor_id: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.event, .{
            .tenant_id = tenant_id,
            .aggregate_type = aggregate_type,
            .aggregate_id = aggregate_id,
            .aggregate_version = cur_version + 1,
            .event_type = event_type,
            .payload = payload,
            .metadata = @as([]const u8, "{}"),
            .actor_id = actor_id,
            .created_at = now,
        });
        defer self.client.event.deinitRow(&row);
        return row.id;
    }

    /// Append an event unconditionally (e.g. created by a fresh aggregate).
    pub fn appendNew(
        self: *EventStore,
        tenant_id: i64,
        aggregate_type: []const u8,
        aggregate_id: []const u8,
        event_type: []const u8,
        payload: []const u8,
        actor_id: i64,
        now: i64,
    ) !i64 {
        const cur = try self.currentVersion(aggregate_type, aggregate_id);
        return self.appendWithCurrent(tenant_id, aggregate_type, aggregate_id, cur, event_type, payload, actor_id, now);
    }

    /// Fetch the full event stream of an aggregate (oldest first).
    pub fn streamOf(self: *EventStore, aggregate_type: []const u8, aggregate_id: []const u8) ![]EventRow {
        const preds = self.client.event.predicates;
        const t_q = preds.aggregate_typeEQ(.{ .string = aggregate_type });
        const i_q = preds.aggregate_idEQ(.{ .string = aggregate_id });
        const and_q = zent.sql.And(&t_q, &i_q);
        var rows = try crud.all(self.client.event, .{and_q});
        defer self.client.event.deinitRows(&rows);
        var out = try self.allocator.alloc(EventRow, rows.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[n] = try self.dupEvent(e);
            n += 1;
        }
        return out;
    }

    /// Events newer than `after_id`, ordered by `id` ascending, up to `limit`.
    /// Used by the projection worker to drain the stream in order. Rows and
    /// their strings are owned by the caller on `store.allocator`.
    pub fn eventsAfter(self: *EventStore, after_id: i64, limit: usize) ![]EventRow {
        if (limit == 0) return self.allocator.alloc(EventRow, 0);
        const sql_limit: usize = @intCast(@min(@as(u64, limit), std.math.maxInt(i64)));
        const preds = self.client.event.predicates;
        var q = self.client.event.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.idGT(.{ .int = after_id })});
        _ = try q.OrderBy(&.{zent.sql.OrderAsc("id")});
        _ = q.Limit(sql_limit);
        var rows = try q.All();
        defer self.client.event.deinitRows(&rows);
        var out = try self.allocator.alloc(EventRow, rows.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[n] = try self.dupEvent(e);
            n += 1;
        }
        return out;
    }

    /// Total event rows (approx. tail sequence since id is monotonic).
    pub fn allCount(self: *EventStore) !i64 {
        return @intCast(try crud.count(self.client.event, .{}));
    }

    // ---- EventPosition (per-projection high-water mark) ----

    /// Read the last-consumed sequence for a projection (0 if none).
    pub fn getPosition(self: *EventStore, name: []const u8) !i64 {
        const preds = self.client.event_position.predicates;
        var q = self.client.event_position.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.position_nameEQ(.{ .string = name })});
        _ = q.Select(&.{"last_sequence"});
        var e = (try q.First()) orelse return 0;
        defer self.client.event_position.deinitRow(&e);
        return e.last_sequence;
    }

    /// Advance a projection's high-water mark (insert or update).
    pub fn setPosition(self: *EventStore, name: []const u8, last_sequence: i64, now: i64) !void {
        const preds = self.client.event_position.predicates;
        var existing = try crud.first(self.client.event_position, .{preds.position_nameEQ(.{ .string = name })});
        if (existing) |*e| {
            defer self.client.event_position.deinitRow(e);
            const id = e.id;
            _ = try crud.update(self.client.event_position, .{
                .last_sequence = last_sequence,
                .processed_at = now,
                .updated_at = now,
            }, .{preds.idEQ(.{ .int = id })});
            return;
        }
        var row = try crud.create(self.client.event_position, .{
            .position_name = name,
            .last_sequence = last_sequence,
            .processed_at = now,
        });
        defer self.client.event_position.deinitRow(&row);
    }

    // ---- ProjectionState (per-projection JSON state blob) ----

    /// Owned copy of a projection's JSON blob on `out_allocator` (`null` when
    /// no row exists under `name`). Free the returned slice with `out_allocator`.
    pub fn getProjectionBlob(self: *EventStore, name: []const u8, out_allocator: std.mem.Allocator) !?[]u8 {
        const preds = self.client.projection_state.predicates;
        var row = (try crud.first(self.client.projection_state, .{preds.nameEQ(.{ .string = name })})) orelse return null;
        defer self.client.projection_state.deinitRow(&row);
        return try out_allocator.dupe(u8, row.json_blob);
    }

    /// Persist (insert or update) a projection's JSON blob under `name`.
    pub fn upsertProjectionBlob(self: *EventStore, name: []const u8, blob: []const u8) !void {
        const preds = self.client.projection_state.predicates;
        const matched = try crud.update(self.client.projection_state, .{ .json_blob = blob }, .{preds.nameEQ(.{ .string = name })});
        if (matched > 0) return;
        var row = try crud.create(self.client.projection_state, .{
            .name = name,
            .json_blob = blob,
        });
        defer self.client.projection_state.deinitRow(&row);
    }
};
