//! Persistence over the zent Client — per-user notifications.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{model.Notification});
pub const infos = graph.types;
pub const Client = schema.Client;
pub const NotificationInfo = infos[0];

pub const NotificationRow = struct {
    id: i64,
    user_id: i64,
    title: []const u8,
    body: []const u8,
    read: bool,
    kind: []const u8,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: NotificationRow, allocator: std.mem.Allocator) void {
        allocator.free(self.title);
        allocator.free(self.body);
        allocator.free(self.kind);
    }
};

pub const NotificationListResult = struct {
    items: []NotificationRow,
    total: i64,

    pub fn free(self: *NotificationListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const NotificationCursorPage = struct {
    items: []NotificationRow,
    next_cursor: ?i64,
    has_more: bool,

    pub fn free(self: *NotificationCursorPage, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const NotificationStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) NotificationStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn dup(self: *NotificationStore, e: anytype) !NotificationRow {
        const title = try self.allocator.dupe(u8, e.title);
        errdefer self.allocator.free(title);
        const body = try self.allocator.dupe(u8, e.body);
        errdefer self.allocator.free(body);
        const kind = try self.allocator.dupe(u8, e.kind);
        errdefer self.allocator.free(kind);
        return .{
            .id = e.id,
            .user_id = e.user_id,
            .title = title,
            .body = body,
            .read = e.read,
            .kind = kind,
            .created_at = e.created_at orelse 0,
            .updated_at = e.updated_at orelse 0,
        };
    }

    pub fn create(self: *NotificationStore, user_id: i64, title: []const u8, body: []const u8, kind: []const u8, now: i64) !i64 {
        var b = try self.client.notification.Create();
        defer b.deinit();
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("title", title);
        _ = try b.setFieldValue("body", body);
        _ = try b.setFieldValue("read", false);
        _ = try b.setFieldValue("kind", kind);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, NotificationInfo, &row, self.allocator);
        return row.id;
    }

    pub fn listForUser(self: *NotificationStore, user_id: i64, page: usize, page_size: usize, unread_only: bool) !NotificationListResult {
        // zent v0.29.7:Where 支持动态 []sql.Predicate — 可选谓词交给 paginatedWithOptions。
        const preds = self.client.notification.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        preds_buf[n_preds] = preds.user_idEQ(.{ .int = user_id });
        n_preds += 1;
        if (unread_only) {
            preds_buf[n_preds] = preds.readEQ(.{ .bool = false });
            n_preds += 1;
        }

        var result = try crud.paginatedWithOptions(self.client.notification, preds_buf[0..n_preds], .{ .sort_col = "created_at", .desc = true }, page, page_size);
        defer result.deinit(infos, NotificationInfo, self.allocator);

        var out = try self.allocator.alloc(NotificationRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dup(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn listForUserCursor(self: *NotificationStore, user_id: i64, after: ?i64, page_size: usize, unread_only: bool) !NotificationCursorPage {
        const preds = self.client.notification.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        preds_buf[n_preds] = preds.user_idEQ(.{ .int = user_id });
        n_preds += 1;
        if (unread_only) {
            preds_buf[n_preds] = preds.readEQ(.{ .bool = false });
            n_preds += 1;
        }

        var page_result = try crud.cursorPage(self.client.notification, preds_buf[0..n_preds], .{
            .cursor_col = "id",
            .after = after,
            .desc = true,
        }, page_size);
        defer page_result.deinit(infos, NotificationInfo, self.allocator);

        var out = try self.allocator.alloc(NotificationRow, page_result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (page_result.items.items) |e| {
            out[n] = try self.dup(e);
            n += 1;
        }
        return .{
            .items = out,
            .next_cursor = page_result.next_cursor,
            .has_more = page_result.has_more,
        };
    }

    pub fn unreadCount(self: *NotificationStore, user_id: i64) !i64 {
        const preds = self.client.notification.predicates;
        return @intCast(try crud.count(self.client.notification, .{
            preds.user_idEQ(.{ .int = user_id }),
            preds.readEQ(.{ .bool = false }),
        }));
    }

    pub fn markRead(self: *NotificationStore, id: i64, user_id: i64) !bool {
        const preds = self.client.notification.predicates;
        var upd = self.client.notification.Update();
        defer upd.deinit();
        _ = try upd.setFieldValue("read", true);
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Where(.{preds.user_idEQ(.{ .int = user_id })});
        return (try upd.Save()) > 0;
    }

    pub fn markAllRead(self: *NotificationStore, user_id: i64) !void {
        const preds = self.client.notification.predicates;
        var upd = self.client.notification.Update();
        defer upd.deinit();
        _ = try upd.setFieldValue("read", true);
        _ = try upd.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try upd.Save();
    }

    pub fn delete(self: *NotificationStore, id: i64, user_id: i64) !bool {
        const preds = self.client.notification.predicates;
        var d = self.client.notification.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        _ = try d.Where(.{preds.user_idEQ(.{ .int = user_id })});
        return (try d.Exec()) > 0;
    }

    /// Global sweep (cron): remove notifications older than `max_age` seconds.
    pub fn purgeOlderThan(self: *NotificationStore, now: i64, max_age: i64) !usize {
        const preds = self.client.notification.predicates;
        const cutoff = now - max_age;
        var d = self.client.notification.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        return try d.Exec();
    }
    /// Total notification count (dashboard stats).
    pub fn countAll(self: *NotificationStore) !i64 {
        return @intCast(try crud.count(self.client.notification, .{}));
    }
};
