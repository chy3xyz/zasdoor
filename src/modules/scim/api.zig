//! SCIM 2.0 HTTP API (minimal, fail-closed user provisioning).
//!
//! All routes are mounted at the server root under `scim/v2` and use a
//! dedicated bearer token (never the admin JWT). Every response body follows
//! RFC 7644: ListResponse / User / Error with the correct URN schemas.

const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;
const service = @import("service.zig");
const model = @import("model.zig");

const ErrorDto = struct {
    schemas: []const []const u8 = &.{model.scim_type_error},
    detail: []const u8,
    status: []const u8,
    scimType: ?[]const u8 = null,
};

const UserDto = struct {
    schemas: []const []const u8 = &.{model.scim_schema_user},
    id: []const u8,
    userName: []const u8,
    displayName: []const u8,
    active: bool,
};

const ListDto = struct {
    schemas: []const []const u8 = &.{model.scim_type_list},
    totalResults: usize,
    startIndex: usize = 1,
    itemsPerPage: usize,
    Resources: []const UserDto,
};

pub fn ScimApi(comptime Service: type) type {
    return struct {
        const Self = @This();
        svc: *Service,

        pub fn init(svc: *Service) Self {
            return .{ .svc = svc };
        }

        /// Server-root paths, no leading slash (same style as oauth/api.zig).
        pub fn registerRoutes(self: *Self, server: *http.Server) !void {
            try server.addRoute(.{ .method = .GET, .path = "scim/v2/Users", .handler = listUsers, .user_data = self });
            try server.addRoute(.{ .method = .POST, .path = "scim/v2/Users", .handler = createUser, .user_data = self });
            try server.addRoute(.{ .method = .GET, .path = "scim/v2/Users/{id}", .handler = getUser, .user_data = self });
            try server.addRoute(.{ .method = .PATCH, .path = "scim/v2/Users/{id}", .handler = patchUser, .user_data = self });
            try server.addRoute(.{ .method = .DELETE, .path = "scim/v2/Users/{id}", .handler = deleteUser, .user_data = self });
            // No /Bulk route, no generic /Users with no filter: fail closed.
        }

        fn selfFrom(ctx: *http.Context) !*Self {
            return ctx.userData(Self) orelse error.MissingHandlerState;
        }

        fn scimError(ctx: *http.Context, status: u16, scim_type: ?[]const u8, detail: []const u8) !void {
            try ctx.setHeader("Cache-Control", "no-store");
            var buf: [8]u8 = undefined;
            const status_s = std.fmt.bufPrint(&buf, "{d}", .{status}) catch return;
            try ctx.jsonStruct(status, ErrorDto{ .detail = detail, .status = status_s, .scimType = scim_type });
        }

        fn badRequest(ctx: *http.Context, detail: []const u8) !void {
            try scimError(ctx, 400, "invalidValue", detail);
        }

        /// Authenticate every request. Returns the tenant id or null after
        /// sending a RFC 6750 / RFC 7644 401 response.
        fn authorize(self: *Self, ctx: *http.Context) ?i64 {
            const tenant = self.svc.authenticate(ctx.header("authorization")) catch {
                ctx.setHeader("WWW-Authenticate", "Bearer realm=\"scim/v2\"") catch {};
                scimError(ctx, 401, null, "Invalid or missing SCIM bearer token") catch {};
                return null;
            };
            return tenant;
        }

        fn userDto(u: model.ScimUser) UserDto {
            return .{
                .id = u.id,
                .userName = u.user_name,
                .displayName = u.display_name,
                .active = u.active,
            };
        }

        fn objStr(v: std.json.Value, key: []const u8) ?[]const u8 {
            if (v != .object) return null;
            const val = v.object.get(key) orelse return null;
            return switch (val) {
                .string => |s| s,
                else => null,
            };
        }

        fn parseBody(ctx: *http.Context) !?std.json.Parsed(std.json.Value) {
            const body = ctx.body orelse return null;
            return std.json.parseFromSlice(std.json.Value, ctx.allocator, body, .{ .allocate = .alloc_always }) catch null;
        }

        fn listUsers(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const tenant = self.authorize(ctx) orelse return;

            const filters = ctx.queryValues("filter");
            if (filters.len == 0) {
                try badRequest(ctx, "filter is required (bulk enumeration is not supported)");
                return;
            }
            if (filters.len > 1) {
                try badRequest(ctx, "multiple filters are not supported");
                return;
            }
            const user_name = service.parseUserNameFilter(filters[0]) orelse {
                try badRequest(ctx, "only 'userName eq \"value\"' filters are supported");
                return;
            };

            var count: usize = 1;
            if (ctx.queryParam("count")) |raw| {
                count = std.fmt.parseInt(usize, raw, 10) catch {
                    try badRequest(ctx, "count must be a positive integer");
                    return;
                };
                if (count == 0 or count > 100) {
                    try badRequest(ctx, "count must be between 1 and 100");
                    return;
                }
            }

            const row_opt = self.svc.findByUserName(ctx.allocator, user_name, tenant) catch {
                try scimError(ctx, 500, null, "internal error");
                return;
            };
            var resources: [1]UserDto = undefined;
            var total: usize = 0;
            if (row_opt) |row| {
                const scim_user = self.svc.toScimUser(row) catch {
                    try scimError(ctx, 500, null, "internal error");
                    return;
                };
                row.free(self.svc.users.store.allocator);
                defer self.svc.freeScimUser(scim_user);
                resources[0] = userDto(scim_user);
                total = 1;
            }
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.jsonStruct(200, ListDto{
                .totalResults = total,
                .itemsPerPage = if (total == 0) 0 else @min(count, 1),
                .Resources = resources[0..total],
            });
        }

        fn createUser(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const tenant = self.authorize(ctx) orelse return;

            var parsed = (try parseBody(ctx)) orelse {
                try badRequest(ctx, "request body must be a JSON object");
                return;
            };
            defer parsed.deinit();
            if (parsed.value != .object) {
                try badRequest(ctx, "request body must be a JSON object");
                return;
            }
            const root = parsed.value;
            const user_name = objStr(root, "userName") orelse {
                try badRequest(ctx, "userName is required");
                return;
            };
            const display_name = objStr(root, "displayName") orelse user_name;
            var active = true;
            if (root.object.get("active")) |v| {
                active = switch (v) {
                    .bool => |b| b,
                    else => {
                        try badRequest(ctx, "active must be a boolean");
                        return;
                    },
                };
            }
            if (root.object.get("schemas")) |sv| {
                if (sv != .array) {
                    try badRequest(ctx, "schemas must be an array");
                    return;
                }
                var found = false;
                for (sv.array.items) |item| {
                    if (item != .string) {
                        try badRequest(ctx, "schemas entries must be strings");
                        return;
                    }
                    if (std.mem.eql(u8, item.string, model.scim_schema_user)) found = true;
                }
                if (!found) {
                    try badRequest(ctx, "unsupported schema");
                    return;
                }
            }

            const id = self.svc.createUser(.{ .user_name = user_name, .display_name = display_name, .active = active }, tenant) catch |err| {
                try provisionError(ctx, err);
                return;
            };
            const row_opt = self.svc.tenantUser(id, tenant) catch |err| switch (err) {
                error.UserNotFound => null,
                else => return try scimError(ctx, 500, null, "internal error"),
            };
            const row = row_opt orelse {
                try scimError(ctx, 500, null, "internal error");
                return;
            };
            const scim_user = self.svc.toScimUser(row) catch {
                row.free(self.svc.users.store.allocator);
                try scimError(ctx, 500, null, "internal error");
                return;
            };
            row.free(self.svc.users.store.allocator);
            defer self.svc.freeScimUser(scim_user);
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.jsonStruct(201, userDto(scim_user));
        }

        fn getUser(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const tenant = self.authorize(ctx) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try scimError(ctx, 404, null, "user not found");
                return;
            };
            const row_opt = self.svc.tenantUser(id, tenant) catch |err| switch (err) {
                error.UserNotFound => null,
                else => return try scimError(ctx, 500, null, "internal error"),
            };
            const row = row_opt orelse {
                try scimError(ctx, 404, null, "user not found");
                return;
            };
            const scim_user = self.svc.toScimUser(row) catch {
                row.free(self.svc.users.store.allocator);
                try scimError(ctx, 500, null, "internal error");
                return;
            };
            row.free(self.svc.users.store.allocator);
            defer self.svc.freeScimUser(scim_user);
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.jsonStruct(200, userDto(scim_user));
        }

        fn patchUser(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const tenant = self.authorize(ctx) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try scimError(ctx, 404, null, "user not found");
                return;
            };

            var parsed = (try parseBody(ctx)) orelse {
                try badRequest(ctx, "request body must be a JSON object");
                return;
            };
            defer parsed.deinit();
            if (parsed.value != .object) {
                try badRequest(ctx, "request body must be a JSON object");
                return;
            }
            const ops_key = if (parsed.value.object.get("Operations") != null) "Operations" else "operations";
            const ops_val = parsed.value.object.get(ops_key) orelse {
                try badRequest(ctx, "Operations are required");
                return;
            };
            if (ops_val != .array or ops_val.array.items.len != 1) {
                try badRequest(ctx, "exactly one operation is supported");
                return;
            }
            const op = ops_val.array.items[0];
            if (op != .object) {
                try badRequest(ctx, "operation must be an object");
                return;
            }
            const op_name = objStr(op, "op") orelse {
                try badRequest(ctx, "operation op is required");
                return;
            };
            const path = objStr(op, "path") orelse {
                try badRequest(ctx, "operation path is required");
                return;
            };
            if (!std.ascii.eqlIgnoreCase(op_name, "replace") or !std.ascii.eqlIgnoreCase(path, "active")) {
                try badRequest(ctx, "only 'replace active' operations are supported");
                return;
            }
            const value = op.object.get("value") orelse {
                try badRequest(ctx, "operation value is required");
                return;
            };
            const active = switch (value) {
                .bool => |b| b,
                else => {
                    try badRequest(ctx, "active value must be a boolean");
                    return;
                },
            };

            self.svc.patchActive(id, active, tenant) catch |err| {
                try provisionError(ctx, err);
                return;
            };
            const row_opt = self.svc.tenantUser(id, tenant) catch |err| switch (err) {
                error.UserNotFound => null,
                else => return try scimError(ctx, 500, null, "internal error"),
            };
            const row = row_opt orelse {
                try scimError(ctx, 404, null, "user not found");
                return;
            };
            const scim_user = self.svc.toScimUser(row) catch {
                row.free(self.svc.users.store.allocator);
                try scimError(ctx, 500, null, "internal error");
                return;
            };
            row.free(self.svc.users.store.allocator);
            defer self.svc.freeScimUser(scim_user);
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.jsonStruct(200, userDto(scim_user));
        }

        fn deleteUser(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const tenant = self.authorize(ctx) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try scimError(ctx, 404, null, "user not found");
                return;
            };
            self.svc.deleteUser(id, tenant) catch |err| {
                try provisionError(ctx, err);
                return;
            };
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.text(204, "");
        }

        fn provisionError(ctx: *http.Context, err: anyerror) !void {
            switch (err) {
                error.InvalidUserName, error.InvalidDisplayName => try badRequest(ctx, "invalid userName or displayName"),
                error.EmailTaken => try scimError(ctx, 409, "uniqueness", "userName already exists"),
                error.UserNotFound => try scimError(ctx, 404, null, "user not found"),
                else => try scimError(ctx, 500, null, "internal error"),
            }
        }
    };
}
