const std = @import("std");
const zmodu = @import("zmodu");
const tests = @import("tests.zig");
const openMemory = tests.openMemory;
const user_persist = @import("modules/user/persistence.zig");
const user_svc = @import("modules/user/service.zig");
const task_persist = @import("modules/task/persistence.zig");
const tenant_persist = @import("modules/tenant/persistence.zig");
const authz_persist = @import("modules/authz/persistence.zig");
const authz_svc = @import("modules/authz/service.zig");
const iam_persist = @import("modules/iam/persistence.zig");
const iam_svc = @import("modules/iam/service.zig");

test "bestpractice: getPasswordHashById projects only password and handles missing id" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user_persist.UserStore.init(a, env.client);

    const id = try store.createUser("Alice", "alice-bp-hash@example.com", "secret-hash-value", false, false, 1, 100);
    const got = (try store.getPasswordHashById(id)).?;
    defer a.free(got);
    try std.testing.expectEqualStrings("secret-hash-value", got);

    try std.testing.expect((try store.getPasswordHashById(999_999_999)) == null);
}

test "bestpractice: login reuses loaded user row, public issueSession works, changePassword bumps token_version atomically" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user_persist.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "bp-secret" });
    var svc = user_svc.UserService.init(&store, &sec, std.testing.io, 3600, 86400);

    const old_pw = "Sup3r-Secret!Old";
    const new_pw = "Sup3r-Secret!New";
    const stored_hash = try sec.module.hashPassword(old_pw);
    defer sec.module.allocator.free(stored_hash);
    const id = try store.createUser("Alice", "alice-bp-login@example.com", stored_hash, false, false, 1, 100);

    const tv_before = (try store.getTokenVersion(id)).?;

    const wrong = try svc.login(a, "alice-bp-login@example.com", "Wrong-Passw0rd!99");
    try std.testing.expect(wrong == null);

    const sess = (try svc.login(a, "ALICE-BP-login@example.com", old_pw)).?;
    try std.testing.expectEqual(id, sess.row.id);
    try std.testing.expect(sess.token.len > 0);
    svc.freeSession(sess);

    const direct = try svc.issueSession(a, "alice-bp-login@example.com", false, 1);
    try std.testing.expectEqual(id, direct.row.id);
    svc.freeSession(direct);

    const for_user = try svc.issueSessionForUser(a, id);
    try std.testing.expectEqual(id, for_user.row.id);
    svc.freeSession(for_user);

    try std.testing.expectError(error.InvalidCredentials, svc.changePassword(id, "Wrong-Passw0rd!99", new_pw));
    try svc.changePassword(id, old_pw, new_pw);

    const tv_after = (try store.getTokenVersion(id)).?;
    try std.testing.expectEqual(tv_before + 1, tv_after);

    const old_login = try svc.login(a, "alice-bp-login@example.com", old_pw);
    try std.testing.expect(old_login == null);

    const new_sess = (try svc.login(a, "alice-bp-login@example.com", new_pw)).?;
    svc.freeSession(new_sess);

    const new_hash = (try store.getPasswordHashById(id)).?;
    defer a.free(new_hash);
    try std.testing.expect(!std.mem.eql(u8, stored_hash, new_hash));
}

test "bestpractice: task claimNext matches getTaskById and requeueStale batches fail and retry" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = task_persist.TaskStore.init(a, env.client);

    const id = try store.createTask("mail.send", "{\"k\":1}", "pending", 1, 0, 3, "prev-err", 50, 100);
    const claimed = (try store.claimNext(200)).?;
    defer claimed.free(a);

    const fetched = (try store.getTaskById(id)).?;
    defer fetched.free(a);
    try std.testing.expectEqual(fetched.id, claimed.id);
    try std.testing.expectEqualStrings(fetched.name, claimed.name);
    try std.testing.expectEqualStrings(fetched.payload, claimed.payload);
    try std.testing.expectEqualStrings(fetched.status, claimed.status);
    try std.testing.expectEqualStrings("claimed", claimed.status);
    try std.testing.expectEqual(fetched.tenant_id, claimed.tenant_id);
    try std.testing.expectEqual(fetched.attempts, claimed.attempts);
    try std.testing.expectEqual(@as(i64, 1), claimed.attempts);
    try std.testing.expectEqual(fetched.max_attempts, claimed.max_attempts);
    try std.testing.expectEqualStrings(fetched.last_error, claimed.last_error);
    try std.testing.expectEqual(fetched.available_at, claimed.available_at);
    try std.testing.expectEqual(fetched.started_at, claimed.started_at);
    try std.testing.expectEqual(@as(i64, 200), claimed.started_at);
    try std.testing.expectEqual(fetched.finished_at, claimed.finished_at);
    try std.testing.expectEqual(fetched.created_at, claimed.created_at);
    try std.testing.expectEqual(fetched.updated_at, claimed.updated_at);
    try std.testing.expectEqual(@as(i64, 200), claimed.updated_at);

    try std.testing.expect((try store.claimNext(200)) == null);

    const live = try store.createTask("mail.send", "{}", "claimed", 1, 0, 2, "", 0, 10);
    const over1 = try store.createTask("mail.send", "{}", "claimed", 1, 2, 2, "boom", 0, 10);
    const over2 = try store.createTask("mail.send", "{}", "claimed", 1, 3, 3, "boom2", 0, 10);
    const fresh = try store.createTask("mail.send", "{}", "pending", 1, 2, 2, "", 50, 990);

    // `createTask` initializes `started_at = 0`; give each claimed task an
    // explicit heartbeat age relative to the stale cutoff (`now - stale_after = 900`).
    {
        const tp = store.client.task.predicates;
        var upd_live = store.client.task.Update();
        defer upd_live.deinit();
        try upd_live.setFields(.{ .started_at = @as(i64, 950) });
        _ = try upd_live.Where(.{tp.idEQ(.{ .int = live })});
        _ = try upd_live.Save();
        for ([_]i64{ id, over1, over2 }) |tid| {
            var upd_stale = store.client.task.Update();
            defer upd_stale.deinit();
            try upd_stale.setFields(.{ .started_at = @as(i64, 800) });
            _ = try upd_stale.Where(.{tp.idEQ(.{ .int = tid })});
            _ = try upd_stale.Save();
        }
    }

    const requeued = try store.requeueStale(1000, 100);
    try std.testing.expectEqual(@as(usize, 3), requeued);

    const first_requeued = (try store.getTaskById(id)).?;
    defer first_requeued.free(a);
    try std.testing.expectEqualStrings("pending", first_requeued.status);
    try std.testing.expectEqual(@as(i64, 1000), first_requeued.available_at);

    const live_row = (try store.getTaskById(live)).?;
    defer live_row.free(a);
    try std.testing.expectEqualStrings("claimed", live_row.status);
    try std.testing.expectEqual(@as(i64, 950), live_row.started_at);

    for ([_]i64{ over1, over2 }) |oid| {
        const orow = (try store.getTaskById(oid)).?;
        defer orow.free(a);
        try std.testing.expectEqualStrings("failed", orow.status);
        try std.testing.expectEqual(@as(i64, 1000), orow.finished_at);
        try std.testing.expectEqualStrings("stale (worker died)", orow.last_error);
        try std.testing.expectEqual(@as(i64, 1000), orow.updated_at);
    }

    const fresh_row = (try store.getTaskById(fresh)).?;
    defer fresh_row.free(a);
    try std.testing.expectEqualStrings("pending", fresh_row.status);
    try std.testing.expectEqual(@as(i64, 50), fresh_row.available_at);
}

test "bestpractice: tenant.update affected-row semantics and authz scoped policy + batch roles + decisions" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();

    var tstore = tenant_persist.TenantStore.init(a, env.client);
    const tid = try tstore.create("Acme", "active", 100);
    try std.testing.expect(try tstore.update(tid, "Acme Renamed", "disabled", 101));
    const trow = (try tstore.getById(tid)).?;
    defer trow.free(a);
    try std.testing.expectEqualStrings("Acme Renamed", trow.name);
    try std.testing.expectEqualStrings("disabled", trow.status);
    try std.testing.expect(!try tstore.update(999_999_999, "Ghost", "active", 102));

    var az_store = authz_persist.AuthzStore.init(a, env.client);
    const p1 = try az_store.createPolicy(1, "t1-pol", "allow", "*", "/doc", "read", "", 10, true, 100);
    const p2 = try az_store.createPolicy(2, "t2-pol", "deny", "*", "/doc", "read", "", 20, true, 100);

    try std.testing.expect(!try az_store.updatePolicyForTenant(p2, 1, .{ .enabled = false }, 101));
    try std.testing.expect(!try az_store.updatePolicyForTenant(999_999_999, 1, .{ .enabled = false }, 101));
    try std.testing.expect(try az_store.updatePolicyForTenant(p1, 1, .{ .name = "t1-renamed", .priority = 50 }, 102));
    try std.testing.expect(try az_store.updatePolicy(p2, .{ .enabled = false }, 103));

    const listed1 = try az_store.listPoliciesForTenant(1);
    defer {
        for (listed1) |r| r.free(a);
        a.free(listed1);
    }
    try std.testing.expectEqual(@as(usize, 1), listed1.len);
    try std.testing.expectEqualStrings("t1-renamed", listed1[0].name);
    try std.testing.expectEqual(@as(i64, 50), listed1[0].priority);
    try std.testing.expectEqualStrings("/doc", listed1[0].resource);

    try az_store.recordDecision(1, 7, "/doc", "read", "allow", "policy", p1, 200);
    try az_store.recordDecision(2, 7, "/doc", "read", "deny", "policy", p2, 201);
    const all_dec = try az_store.listDecisions(10);
    defer {
        for (all_dec) |d| d.free(a);
        a.free(all_dec);
    }
    try std.testing.expectEqual(@as(usize, 2), all_dec.len);
    try std.testing.expectEqual(@as(i64, 2), all_dec[0].tenant_id);

    const t1_dec = try az_store.listDecisionsForTenant(1, 10);
    defer {
        for (t1_dec) |d| d.free(a);
        a.free(t1_dec);
    }
    try std.testing.expectEqual(@as(usize, 1), t1_dec.len);
    try std.testing.expectEqual(@as(i64, 1), t1_dec[0].tenant_id);

    // Batch role loading + AuthzService role matching (loadRolesOnce).
    var istore = iam_persist.IamStore.init(a, env.client);
    var isec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "bp-iam-secret" });
    var isvc = iam_svc.IamService.init(a, std.testing.io, &istore, &isec);
    const r1 = try istore.createRole(1, 0, "ops", "Ops", "[\"doc.read\"]", 100);
    const r2 = try istore.createRole(2, 0, "other", "Other", "[]", 100);
    _ = try istore.assignRole(1, 77, r1, 0, 100);

    const batch = try az_store.listRolesByIds(a, &.{ r2, r1, r1, 999_999 }, 1);
    defer {
        for (batch) |r| r.free(a);
        a.free(batch);
    }
    // tenant_id = 1 filters out r2; dedup preserves first-seen input order.
    try std.testing.expectEqual(@as(usize, 1), batch.len);
    try std.testing.expectEqual(r1, batch[0].id);

    const batch_all = try az_store.listRolesByIds(a, &.{ r2, r1 }, null);
    defer {
        for (batch_all) |r| r.free(a);
        a.free(batch_all);
    }
    try std.testing.expectEqual(@as(usize, 2), batch_all.len);
    try std.testing.expectEqual(r2, batch_all[0].id);
    try std.testing.expectEqual(r1, batch_all[1].id);

    const role_pol = try az_store.createPolicy(1, "role-pol", "allow", "role:ops", "/ops", "read", "", 5, true, 100);
    _ = role_pol;
    var az_service = authz_svc.AuthzService.initWithStore(a, &isvc, &az_store);
    const info = try az_service.authorizeDetailed(77, "/ops", "read", .{ .tenant_id = 1, .project_id = null, .now = 300, .record_unknown = false });
    try std.testing.expectEqual(authz_svc.Decision.allow, info.decision);
    try std.testing.expectEqual(authz_svc.DecisionSource.policy, info.source);
}

test "bestpractice: bridge writePrometheus renders zent_pool_* families without a live server" {
    const a = std.testing.allocator;
    var bridge: @import("zent").sql_pool_metrics.Bridge = .{};
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    const FakeStats = struct {
        in_use: usize = 1,
        available: usize = 7,
        waiters: usize = 0,
        exhausted_total: u64 = 0,
        oldest_borrow_ms: i64 = 0,
    };
    try bridge.writePrometheus(&aw.writer, "pg", FakeStats{});
    try std.testing.expect(std.mem.indexOf(u8, aw.writer.buffered(), "zent_pool_in_use{pool=\"pg\"} 1") != null);
}
