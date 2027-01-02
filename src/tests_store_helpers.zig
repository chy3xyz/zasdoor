//! Round-trip coverage for store helpers that otherwise have no production or
//! test caller yet (Zig lazy analysis skips unreferenced functions).

const std = @import("std");
const zent = @import("zent");
const tests = @import("tests.zig");
const openMemory = tests.openMemory;

const iam_persist = @import("modules/iam/persistence.zig");
const mfa_persist = @import("modules/mfa/persistence.zig");
const ai_persist = @import("modules/ai/persistence.zig");
const file_persist = @import("modules/file/persistence.zig");

test "store helpers: ai getProviderByName and file getByStorageKey round-trip" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var ai_store = ai_persist.AiStore.init(a, env.client);
    _ = try ai_store.createProvider("helper-prov", "https://api.example.com", "enc-key", "[\"m1\"]", "[]", true, 100);

    const prov = (try ai_store.getProviderByName("helper-prov")).?;
    defer prov.free(a);
    try std.testing.expectEqualStrings("helper-prov", prov.name);
    try std.testing.expectEqualStrings("https://api.example.com", prov.endpoint);
    try std.testing.expect(prov.enabled);
    try std.testing.expect((try ai_store.getProviderByName("missing-prov")) == null);

    var file_store = file_persist.FileStore.init(a, env.client);
    _ = try file_store.create("note.txt", "stor/key-1", "text/plain", 42, 7, 1, 100);

    const file = (try file_store.getByStorageKey("stor/key-1")).?;
    defer file.free(a);
    try std.testing.expectEqualStrings("stor/key-1", file.storage_key);
    try std.testing.expectEqualStrings("note.txt", file.name);
    try std.testing.expectEqual(@as(i64, 42), file.size_bytes);
    try std.testing.expect((try file_store.getByStorageKey("stor/missing")) == null);
}

test "store helpers: iam removeRoleAssignment and tenant-scoped code/token/consent/device lookups" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var store = iam_persist.IamStore.init(a, env.client);

    const role_id = try store.createRole(1, 0, "helper-role", "Helper", "[]", 100);
    const assignment_id = try store.assignRole(1, 55, role_id, 0, 100);
    try store.removeRoleAssignment(assignment_id);
    const ids_after = try store.listRoleIdsForUserForTenant(55, null, 1);
    defer a.free(ids_after);
    try std.testing.expectEqual(@as(usize, 0), ids_after.len);

    _ = try store.createAuthCode(1, 9, 55, "ac-hash-1", "https://cb", "openid", "nonce-1", "", "", 200, 100);
    const ac = (try store.getAuthCodeByHashForTenant("ac-hash-1", 1)).?;
    defer ac.free(a);
    try std.testing.expectEqualStrings("openid", ac.scope);
    try std.testing.expectEqual(@as(i64, 1), ac.tenant_id);
    try std.testing.expect((try store.getAuthCodeByHashForTenant("ac-hash-1", 2)) == null);
    try std.testing.expect((try store.getAuthCodeByHashForTenant("wrong-hash", 1)) == null);

    _ = try store.createRefreshToken(1, 9, 55, 0, "rt-hash-1", "fam-1", "openid", 200, 100);
    const rt = (try store.findRefreshTokenByHashForTenant("rt-hash-1", 1)).?;
    defer rt.free(a);
    try std.testing.expectEqualStrings("fam-1", rt.family_id);
    try std.testing.expectEqualStrings("rt-hash-1", rt.token_hash);
    try std.testing.expect((try store.findRefreshTokenByHashForTenant("rt-hash-1", 2)) == null);

    _ = try store.upsertConsent(1, 9, 55, "openid email", 100);
    const consent = (try store.getConsentForTenant(9, 55, 1)).?;
    defer consent.free(a);
    try std.testing.expectEqualStrings("openid email", consent.scope);
    try std.testing.expect((try store.getConsentForTenant(9, 55, 2)) == null);

    _ = try store.createDeviceCode(1, 9, "dc-hash-1", "USER-CODE-1", "openid", 200, 100);
    const dc_hash = (try store.getDeviceCodeByHashForTenant("dc-hash-1", 1)).?;
    defer dc_hash.free(a);
    try std.testing.expectEqualStrings("USER-CODE-1", dc_hash.user_code);
    const dc_user = (try store.getDeviceCodeByUserCodeForTenant("USER-CODE-1", 1)).?;
    defer dc_user.free(a);
    try std.testing.expectEqualStrings("dc-hash-1", dc_user.device_code_hash);
    try std.testing.expect((try store.getDeviceCodeByHashForTenant("dc-hash-1", 2)) == null);
    try std.testing.expect((try store.getDeviceCodeByUserCodeForTenant("USER-CODE-1", 2)) == null);
}

test "store helpers: mfa deleteExpiredFederatedStates removes only expired rows" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var store = mfa_persist.MfaStore.init(a, env.client);
    _ = try store.createFederatedState(1, 1, "state-expired", "/cb", 100, 10);
    _ = try store.createFederatedState(1, 1, "state-live", "/cb", 300, 10);

    try store.deleteExpiredFederatedStates(150);

    const crud = zent.crud_helpers;
    const preds = store.client.federated_state.predicates;
    try std.testing.expect((try crud.first(store.client.federated_state, .{preds.stateEQ(.{ .string = "state-expired" })})) == null);
    var live = (try crud.first(store.client.federated_state, .{preds.stateEQ(.{ .string = "state-live" })})).?;
    defer store.client.federated_state.deinitRow(&live);
    try std.testing.expectEqualStrings("state-live", live.state);
}

const es_persist = @import("modules/eventstore/persistence.zig");
const es_service = @import("modules/eventstore/service.zig");
const user_snapshot = @import("modules/eventstore/service_user_snapshot.zig");
var test_projection_calls: usize = 0;

test "eventstore: eventsAfter batches in id order and worker drains backlog over 100" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var store = es_persist.EventStore.init(a, env.client);
    for (0..250) |i| {
        _ = try store.appendNew(1, "order", "o1", "order.step", "{\"i\":1}", 1, 100 + @as(i64, @intCast(i)));
    }

    const p1 = try store.eventsAfter(0, 100);
    defer {
        for (p1) |r| r.free(store.allocator);
        store.allocator.free(p1);
    }
    try std.testing.expectEqual(@as(usize, 100), p1.len);
    for (p1[1..], 1..) |row, idx| {
        try std.testing.expect(row.id > p1[idx - 1].id);
    }

    const p2 = try store.eventsAfter(p1[p1.len - 1].id, 100);
    defer {
        for (p2) |r| r.free(store.allocator);
        store.allocator.free(p2);
    }
    try std.testing.expectEqual(@as(usize, 100), p2.len);
    try std.testing.expect(p2[0].id > p1[p1.len - 1].id);

    const p3 = try store.eventsAfter(p2[p2.len - 1].id, 100);
    defer {
        for (p3) |r| r.free(store.allocator);
        store.allocator.free(p3);
    }
    try std.testing.expectEqual(@as(usize, 50), p3.len);

    const tail = try store.eventsAfter(p3[p3.len - 1].id, 100);
    store.allocator.free(tail);
    try std.testing.expectEqual(@as(usize, 0), tail.len);
    const zero_limit = try store.eventsAfter(0, 0);
    store.allocator.free(zero_limit);
    try std.testing.expectEqual(@as(usize, 0), zero_limit.len);

    // Fresh projection from cursor 0: >100 pending events must drain in a
    // single project() call, and re-running must not re-consume them.
    test_projection_calls = 0;
    const CounterProj = struct {
        fn run(_: std.mem.Allocator, _: *es_persist.EventStore, state: []const u8, _: es_persist.EventRow) anyerror![]const u8 {
            test_projection_calls += 1;
            return state;
        }
    };
    var projs = [_]es_service.Projection{.{ .name = "drain_test", .run = CounterProj.run }};
    var ev_svc = es_service.EventService.init(a, std.testing.io, &store, &projs);
    try ev_svc.project();
    try std.testing.expectEqual(@as(usize, 250), test_projection_calls);
    try std.testing.expectEqual(p3[p3.len - 1].id, try store.getPosition("drain_test"));
    try ev_svc.project();
    try std.testing.expectEqual(@as(usize, 250), test_projection_calls);
}

test "eventstore: projection blob upsert and cross-allocator replay/snapshot frees" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var store = es_persist.EventStore.init(a, env.client);
    _ = try store.appendNew(1, "user", "u1", "user.registered", "{\"name\":\"Alice\",\"email\":\"a@x\"}", 1, 100);
    _ = try store.appendNew(1, "user", "u1", "user.name_changed", "{\"name\":\"Alicia\"}", 1, 110);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const arena_alloc = arena.allocator();

    // Store rows are allocated on `a` but must be released on store.allocator,
    // not on the caller's arena allocator passed into replayAll.
    const blob = try user_snapshot.replayAll(&store, arena_alloc);
    try std.testing.expect(std.mem.indexOf(u8, blob, "Alicia") != null);

    const snap_saved = try user_snapshot.getSnapshot(&store, arena_alloc);
    try std.testing.expectEqualStrings(blob, snap_saved);

    // Update branch keeps a single row and replaces the blob.
    try store.upsertProjectionBlob(user_snapshot.projection_name, "{\"replaced\":true}");
    const updated = (try store.getProjectionBlob(user_snapshot.projection_name, a)).?;
    defer a.free(updated);
    try std.testing.expectEqualStrings("{\"replaced\":true}", updated);

    try user_snapshot.saveBlob(&store, "other", "{}");
    const crud = zent.crud_helpers;
    try std.testing.expectEqual(@as(i64, 2), try crud.count(store.client.projection_state, .{}));
}

test "pagination: non-unique sort keys use id tiebreaker with stable order and totals" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    const user_persist = @import("modules/user/persistence.zig");
    var user_store = user_persist.UserStore.init(a, env.client);
    for (0..5) |i| {
        var email_buf: [32]u8 = undefined;
        const email = try std.fmt.bufPrint(&email_buf, "tie-{d}@example.com", .{i});
        _ = try user_store.createUser("SameName", email, "hash", false, false, 1, 100);
    }

    var seen_ids: [5]i64 = undefined;
    var seen_n: usize = 0;
    for (1..4) |page| {
        var res = try user_store.listUsers(page, 2, null, null, "name", false);
        defer res.free(a);
        try std.testing.expectEqual(@as(i64, 5), res.total);
        for (res.items) |row| {
            seen_ids[seen_n] = row.id;
            seen_n += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 5), seen_n);
    for (seen_ids[1..], 1..) |id, idx| {
        try std.testing.expect(id > seen_ids[idx - 1]);
    }

    // Page/size 0 fallback parity with paginatedWithOptions (10 rows default page size).
    var def_res = try user_store.listUsers(0, 0, null, null, "name", false);
    defer def_res.free(a);
    try std.testing.expectEqual(@as(i64, 5), def_res.total);
    try std.testing.expectEqual(@as(usize, 5), def_res.items.len);

    const notify_persist = @import("modules/notify/persistence.zig");
    var notify_store = notify_persist.NotificationStore.init(a, env.client);
    for (0..5) |i| {
        var title_buf: [32]u8 = undefined;
        const title = try std.fmt.bufPrint(&title_buf, "n-{d}", .{i});
        _ = try notify_store.create(77, title, "body", "info", 100);
    }
    var prev_id: i64 = std.math.maxInt(i64);
    var count_seen: usize = 0;
    for (1..4) |page| {
        var res = try notify_store.listForUser(77, page, 2, false);
        defer res.free(a);
        try std.testing.expectEqual(@as(i64, 5), res.total);
        for (res.items) |row| {
            try std.testing.expect(row.id < prev_id);
            prev_id = row.id;
            count_seen += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 5), count_seen);
}

test "user updateAdminUser SaveOne semantics and sql_statement renderArgs" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    const user_persist = @import("modules/user/persistence.zig");
    var store = user_persist.UserStore.init(a, env.client);
    try std.testing.expectError(error.NotFound, store.updateAdminUser(999_999_999, "Ghost", null, null, null, 100));

    const id = try store.createUser("Before", "before-s1@example.com", "hash", false, false, 1, 100);
    try store.updateAdminUser(id, "After", null, null, null, 101);
    var row = (try store.getUserById(id)).?;
    defer row.free(a);
    try std.testing.expectEqualStrings("After", row.name);

    var pg = try zent.sql_statement.renderArgs(zent.sql_dialect.Dialect.postgres, a, "SELECT ?, ?, ?", .{ @as(i64, 7), "hi", @as(?i64, null) });
    defer pg.deinit(a);
    try std.testing.expectEqual(@as(usize, 3), pg.args.len);
    try std.testing.expectEqualStrings("SELECT $1, $2, $3", pg.sql);

    var lite = try zent.sql_statement.renderArgs(zent.sql_dialect.Dialect.sqlite, a, "SELECT ?, ?", .{ true, "x" });
    defer lite.deinit(a);
    try std.testing.expectEqualStrings("SELECT ?, ?", lite.sql);

    try std.testing.expectError(error.ParamCountMismatch, zent.sql_statement.renderArgs(zent.sql_dialect.Dialect.sqlite, a, "SELECT ?, ?", .{1}));
}

var test_cache_loader_calls: usize = 0;

test "cache getOrSet returns caller-owned slice on both hit and miss with no leaks" {
    const a = std.testing.allocator;
    const cache_mod = @import("services/cache.zig");
    var cache = cache_mod.CacheService.init(a, std.testing.io, 16, 60);
    defer cache.deinit();

    const Loader = struct {
        fn load(allocator: std.mem.Allocator) anyerror![]const u8 {
            test_cache_loader_calls += 1;
            return allocator.dupe(u8, "loaded-value");
        }
    };

    test_cache_loader_calls = 0;
    const v1 = try cache.getOrSet(a, "k1", Loader.load);
    defer a.free(v1);
    try std.testing.expectEqualStrings("loaded-value", v1);

    const v2 = try cache.getOrSet(a, "k1", Loader.load);
    defer a.free(v2);
    try std.testing.expectEqualStrings("loaded-value", v2);

    try std.testing.expectEqual(@as(usize, 1), test_cache_loader_calls);
}
