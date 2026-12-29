//! Materialized user snapshot projection.
//!
//! Unlike the append-only facts projection in service_user_projection.zig, this
//! projection maintains one current-state JSON object per user by folding the
//! user.* event stream: registered/name_changed/verified/disabled events
//! mutate a small state machine, and the resulting blob is persisted in the
//! ProjectionState table. replayAll folds the entire stream from scratch; a
//! ProjectionFn wrapper folds incrementally so the standard EventService
//! worker can keep it current.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const persist = @import("persistence.zig");
const service = @import("service.zig");

pub const EventRow = service.EventRow;
pub const EventStore = persist.EventStore;

/// Name under which the folded snapshot blob is stored in ProjectionState.
pub const projection_name = "users_snapshot";

/// Escape a string for embedding in a JSON object literal. The caller owns
/// the returned buffer.
fn jsonEscape(allocator: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, s.len + 2);
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (c < 0x20) {
                    try out.print(allocator, "\\u{x:0>4}", .{c});
                } else {
                    try out.append(allocator, c);
                }
            },
        }
    }
    return out.toOwnedSlice(allocator);
}

/// A user's current state as encoded in the snapshot blob.
pub const Snapshot = struct {
    user_id: []const u8,
    name: []const u8,
    email: []const u8,
    verified: bool = false,
    disabled: bool = false,
    last_sequence: i64 = 0,

    /// Encode as a stable JSON object. Caller owns the result.
    pub fn toJson(self: Snapshot, allocator: std.mem.Allocator) ![]const u8 {
        const name = try jsonEscape(allocator, self.name);
        defer allocator.free(name);
        const email = try jsonEscape(allocator, self.email);
        defer allocator.free(email);
        const uid = try jsonEscape(allocator, self.user_id);
        defer allocator.free(uid);
        return std.fmt.allocPrint(
            allocator,
            "{{\"user_id\":\"{s}\",\"name\":\"{s}\",\"email\":\"{s}\",\"verified\":{s},\"disabled\":{s},\"last_sequence\":{d}}}",
            .{
                uid,
                name,
                email,
                if (self.verified) "true" else "false",
                if (self.disabled) "true" else "false",
                self.last_sequence,
            },
        );
    }
};

/// Read a single string field from a flat JSON payload, if present.
fn payloadString(allocator: std.mem.Allocator, payload: []const u8, key: []const u8) !?[]const u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, payload, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const v = parsed.value.object.get(key) orelse return null;
    if (v != .string) return null;
    return try allocator.dupe(u8, v.string);
}

/// Fold one event into a user's snapshot. Returns an owned, newly built blob
/// (or the same slice when the event is not a user event and nothing changed).
pub fn apply(
    allocator: std.mem.Allocator,
    state: []const u8,
    ev: EventRow,
) ![]const u8 {
    if (!std.mem.startsWith(u8, ev.event_type, "user.")) return state;

    // All temporary decode allocations live in an arena, freed on return.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Decode current state (tolerant of the default "{}" blob).
    var cur: Snapshot = .{ .user_id = ev.aggregate_id, .name = "", .email = "" };
    var parsed = std.json.parseFromSlice(std.json.Value, a, state, .{}) catch null;
    defer if (parsed) |*p| p.deinit();
    if (parsed) |p| {
        if (p.value == .object) {
            const obj = p.value.object;
            if (obj.get("name")) |v| {
                if (v == .string) cur.name = v.string;
            }
            if (obj.get("email")) |v| {
                if (v == .string) cur.email = v.string;
            }
            if (obj.get("verified")) |v| {
                if (v == .bool) cur.verified = v.bool;
            }
            if (obj.get("disabled")) |v| {
                if (v == .bool) cur.disabled = v.bool;
            }
        }
    }

    if (std.mem.eql(u8, ev.event_type, "user.registered")) {
        if (try payloadString(a, ev.payload, "name")) |v| {
            cur.name = v;
        }
        if (try payloadString(a, ev.payload, "email")) |v| {
            cur.email = v;
        }
    } else if (std.mem.eql(u8, ev.event_type, "user.name_changed")) {
        if (try payloadString(a, ev.payload, "name")) |v| {
            cur.name = v;
        }
    } else if (std.mem.eql(u8, ev.event_type, "user.email_changed")) {
        if (try payloadString(a, ev.payload, "email")) |v| {
            cur.email = v;
        }
    } else if (std.mem.eql(u8, ev.event_type, "user.verified")) {
        cur.verified = true;
    } else if (std.mem.eql(u8, ev.event_type, "user.disabled")) {
        if (try payloadString(a, ev.payload, "disabled")) |v| {
            cur.disabled = std.mem.eql(u8, v, "true");
        } else {
            cur.disabled = true;
        }
    }
    cur.last_sequence = ev.id;
    // toJson duplicates the strings into the caller's allocator, so the
    // returned blob stays valid after the arena is freed.
    return cur.toJson(allocator);
}

/// ProjectionFn-compatible incremental projection. Persists the folded state
/// under `projection_name` in the ProjectionState table so it survives worker
/// restarts.
pub fn project(
    allocator: std.mem.Allocator,
    store: *EventStore,
    state: []const u8,
    ev: EventRow,
) ![]const u8 {
    const new_state = try apply(allocator, state, ev);
    if (new_state.ptr == state.ptr) return state;
    errdefer allocator.free(new_state);
    try saveBlob(store, projection_name, new_state);
    return new_state;
}

/// Read the snapshot blob from ProjectionState. Returns an owned copy; the
/// caller must free it.
pub fn getSnapshot(store: *EventStore, allocator: std.mem.Allocator) ![]const u8 {
    const client = store.client;
    const preds = client.projection_state.predicates;
    var row = (try crud.first(client.projection_state, .{preds.nameEQ(.{ .string = projection_name })})) orelse return try allocator.dupe(u8, "{}");
    defer zent.codegen.deinitEntity(persist.infos, persist.ProjectionStateInfo, &row, allocator);
    return try allocator.dupe(u8, row.json_blob);
}

/// Persist (insert or update) a snapshot blob in ProjectionState.
pub fn saveBlob(store: *EventStore, name: []const u8, blob: []const u8) !void {
    const allocator = store.allocator;
    const client = store.client;
    const preds = client.projection_state.predicates;
    var existing = try crud.first(client.projection_state, .{preds.nameEQ(.{ .string = name })});
    if (existing) |*e| {
        defer zent.codegen.deinitEntity(persist.infos, persist.ProjectionStateInfo, e, allocator);
        const id = e.id;
        var u = client.projection_state.Update();
        defer u.deinit();
        _ = try u.setFieldValue("json_blob", blob);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
        return;
    }
    var b = try client.projection_state.Create();
    defer b.deinit();
    _ = try b.setFieldValue("name", name);
    _ = try b.setFieldValue("json_blob", blob);
    var row = try b.Save();
    defer zent.codegen.deinitEntity(persist.infos, persist.ProjectionStateInfo, &row, allocator);
}

/// Replay the full event stream to rebuild the current snapshot from scratch.
/// Only user.* events are folded; the final blob is persisted in
/// ProjectionState. Caller owns and must free the returned blob.
pub fn replayAll(store: *EventStore, allocator: std.mem.Allocator) ![]const u8 {
    const events = try store.eventsAfter(0, std.math.maxInt(usize));
    defer {
        for (events) |ev| ev.free(allocator);
        allocator.free(events);
    }
    var state: []const u8 = "{}";
    var owned: ?[]const u8 = null;
    defer if (owned) |b| allocator.free(b);
    for (events) |ev| {
        const next = try apply(allocator, state, ev);
        if (next.ptr != state.ptr) {
            if (owned) |prev| allocator.free(prev);
            owned = next;
            state = next;
        }
    }
    try saveBlob(store, projection_name, state);
    return try allocator.dupe(u8, state);
}

test "user snapshot folds a user stream and persists via ProjectionState" {
    const allocator = std.testing.allocator;
    const db_mod = @import("../../db.zig");
    const schema = @import("../../schema.zig");
    var env = try db_mod.StoreEnv(schema.infos, .{persist.infos}).open(allocator, .sqlite, ":memory:");
    defer env.deinit();
    var store = EventStore.init(allocator, env.client);

    _ = try store.appendNew(1, "user", "u1", "user.registered", "{\"name\":\"Alice\",\"email\":\"a@x\"}", 1, 100);
    _ = try store.appendNew(1, "user", "u1", "user.name_changed", "{\"name\":\"Alicia\"}", 1, 110);
    _ = try store.appendNew(1, "user", "u1", "user.verified", "{}", 1, 120);
    _ = try store.appendNew(1, "org", "o1", "org.created", "{}", 1, 130); // ignored

    const blob = try replayAll(&store, allocator);
    defer allocator.free(blob);
    try std.testing.expect(std.mem.indexOf(u8, blob, "\"name\":\"Alicia\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, blob, "\"email\":\"a@x\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, blob, "\"verified\":true") != null);

    const saved = try getSnapshot(&store, allocator);
    defer allocator.free(saved);
    try std.testing.expectEqualStrings(blob, saved);
}
