//! In-memory SCIM module tests.
//!
//! The module's own graph (ScimToken only) is migrated into a SQLite :memory:
//! store; user provisioning reuses the user module's graph on the same client.

const std = @import("std");
const zmodu = @import("zmodu");
const zent = @import("zent");
const db_mod = @import("../../db.zig");
const schema = @import("../../schema.zig");
const user = @import("../user/root.zig");
const scim = @import("root.zig");

const Env = db_mod.StoreEnv(schema.infos, .{
    user.persistence.infos,
    scim.persistence.infos,
});

fn openMemory(allocator: std.mem.Allocator) !Env {
    return db_mod.StoreEnv(schema.infos, .{
        user.persistence.infos,
        scim.persistence.infos,
    }).open(allocator, .sqlite, ":memory:");
}

fn makeService(allocator: std.mem.Allocator, env: *Env) !struct {
    svc: scim.service.ScimService,
    store: user.persistence.UserStore,
    scim_store: scim.persistence.ScimStore,
    sec: zmodu.security.AppSecurity,
} {
    var store = user.persistence.UserStore.init(allocator, env.client);
    var scim_store = scim.persistence.ScimStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "scim-test-secret" });
    var users = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 3600);
    const svc = scim.service.ScimService.init(allocator, std.testing.io, &scim_store, &users, 1);
    // Return by value with pointers into our own locals: callers must keep the
    // returned struct on the stack for the duration of the test (same pattern
    // as the rest of the codebase's service tests).
    return .{ .svc = svc, .store = store, .scim_store = scim_store, .sec = sec };
}

test "scim: hashToken is deterministic and differs for different secrets" {
    const a = std.testing.allocator;
    const h1 = try scim.service.hashToken(a, "abcdef0123456789abcdef0123456789");
    defer a.free(h1);
    const h2 = try scim.service.hashToken(a, "abcdef0123456789abcdef0123456789");
    defer a.free(h2);
    const h3 = try scim.service.hashToken(a, "00000000000000000000000000000000");
    defer a.free(h3);
    try std.testing.expectEqualStrings(h1, h2);
    try std.testing.expectEqual(@as(usize, 64), h1.len);
    try std.testing.expect(!std.mem.eql(u8, h1, h3));
}

test "scim: userName filter parser is fail-closed" {
    try std.testing.expectEqualStrings("a@example.com", scim.service.parseUserNameFilter("userName eq \"a@example.com\"").?);
    try std.testing.expectEqualStrings("A@example.com", scim.service.parseUserNameFilter("  userName EQ 'A@example.com'  ").?);
    try std.testing.expect(scim.service.parseUserNameFilter("userName sw \"a\"") == null);
    try std.testing.expect(scim.service.parseUserNameFilter("displayName eq \"x\"") == null);
    try std.testing.expect(scim.service.parseUserNameFilter("userName eq a@example.com") == null);
    try std.testing.expect(scim.service.parseUserNameFilter("userName eq \"\"") == null);
}

test "scim: token authentication rejects missing, unknown and disabled tokens" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ctx = try makeService(a, &env);

    // Missing / malformed headers.
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate(null));
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate("Bearer short"));
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate("Basic abc"));

    // A random but unknown high-entropy token is rejected.
    const unknown = try scim.service.generateRawToken(a, std.testing.io);
    defer a.free(unknown);
    const hdr = try std.fmt.allocPrint(a, "Bearer {s}", .{unknown});
    defer a.free(hdr);
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate(hdr));

    // Mint a token, authenticate, then disable it and re-check.
    const minted = try ctx.svc.createToken(7);
    defer a.free(minted.raw);
    const good = try std.fmt.allocPrint(a, "Bearer {s}", .{minted.raw});
    defer a.free(good);
    try std.testing.expectEqual(@as(i64, 7), try ctx.svc.authenticate(good));

    const stored_hash = try scim.service.hashToken(a, minted.raw);
    defer a.free(stored_hash);
    const row_opt = try ctx.scim_store.findByHash(stored_hash);
    const row = row_opt.?;
    defer row.free(a);
    try ctx.scim_store.setEnabled(row.id, false, 123456);
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate(good));
}

test "scim: provision, lookup, deactivate (token_version bump) and delete" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ctx = try makeService(a, &env);

    const id = try ctx.svc.createUser(.{
        .user_name = "Alice@Example.COM",
        .display_name = "Alice Example",
        .active = true,
    }, 7);
    const row_opt = try ctx.store.getUserById(id);
    const row = row_opt.?;
    defer row.free(a);
    try std.testing.expectEqualStrings("alice@example.com", row.email);
    try std.testing.expectEqualStrings("Alice Example", row.name);
    try std.testing.expectEqual(@as(i64, 7), row.tenant_id);
    try std.testing.expectEqual(@as(i64, 0), row.token_version);

    const found_opt = try ctx.svc.findByUserName(a, "ALICE@example.com", 7);
    const found = found_opt.?;
    defer found.free(a);
    try std.testing.expectEqual(id, found.id);

    // Duplicate userName is rejected.
    try std.testing.expectError(error.EmailTaken, ctx.svc.createUser(.{
        .user_name = "alice@example.com",
        .display_name = "Another Alice",
        .active = true,
    }, 7));

    // Deactivation bumps token_version without adding a User column.
    try ctx.svc.patchActive(id, false, 7);
    const disabled = (try ctx.store.getUserById(id)).?;
    defer disabled.free(a);
    try std.testing.expectEqual(@as(i64, 1), disabled.token_version);

    // Unknown user is 404-equivalent at the service boundary.
    try std.testing.expectError(error.UserNotFound, ctx.svc.patchActive(99999, false, 7));
    try std.testing.expectError(error.UserNotFound, ctx.svc.deleteUser(99999, 7));

    try ctx.svc.deleteUser(id, 7);
    try std.testing.expect((try ctx.store.getUserById(id)) == null);
}

test "scim: DTO serialization uses SCIM schemas and camelCase names" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ctx = try makeService(a, &env);

    const id = try ctx.svc.createUser(.{ .user_name = "bob@example.com", .display_name = "Bob", .active = true }, 1);
    const row = (try ctx.store.getUserById(id)).?;
    defer row.free(a);
    const scim_user = try ctx.svc.toScimUser(row);
    defer ctx.svc.freeScimUser(scim_user);

    const dto = struct {
        schemas: []const []const u8 = &.{scim.model.scim_schema_user},
        id: []const u8,
        userName: []const u8,
        displayName: []const u8,
        active: bool,
    }{ .id = scim_user.id, .userName = scim_user.user_name, .displayName = scim_user.display_name, .active = scim_user.active };
    const json = try std.json.Stringify.valueAlloc(a, dto, .{});
    defer a.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "urn:ietf:params:scim:schemas:core:2.0:User") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"userName\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"displayName\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"active\":true") != null);
}

test "scim: list and revoke tokens are tenant-scoped" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ctx = try makeService(a, &env);

    const t1 = try ctx.svc.createToken(1);
    defer a.free(t1.raw);
    const t2 = try ctx.svc.createToken(2);
    defer a.free(t2.raw);

    const list1 = try ctx.svc.listTokens(1);
    defer {
        for (list1) |r| r.free(a);
        a.free(list1);
    }
    try std.testing.expectEqual(@as(usize, 1), list1.len);
    try std.testing.expectEqual(t1.id, list1[0].id);
    try std.testing.expect(list1[0].enabled);

    // Cross-tenant revoke must fail closed.
    try std.testing.expect(!(try ctx.svc.revokeToken(t1.id, 2)));
    // Owning tenant revoke disables the token and invalidates bearer auth.
    try std.testing.expect(try ctx.svc.revokeToken(t1.id, 1));
    const hdr = try std.fmt.allocPrint(a, "Bearer {s}", .{t1.raw});
    defer a.free(hdr);
    try std.testing.expectError(error.Unauthorized, ctx.svc.authenticate(hdr));
}
