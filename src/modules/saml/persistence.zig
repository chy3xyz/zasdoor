//! SAML 2.0 SP persistence: assertion replay cache and login tickets.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{ model.SamlAssertionReplay, model.SamlLoginTicket });
pub const infos = graph.types;
pub const Client = schema.Client;
pub const ReplayInfo = infos[0];
pub const TicketInfo = infos[1];

pub const SamlLoginTicketRow = struct {
    id: i64,
    tenant_id: i64,
    provider_id: i64,
    ticket: []const u8,
    user_id: i64,
    redirect_to: []const u8,
    expires_at: i64,
    used: bool,

    pub fn free(self: SamlLoginTicketRow, a: std.mem.Allocator) void {
        a.free(self.ticket);
        a.free(self.redirect_to);
    }
};

pub const SamlStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) SamlStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn dupTicket(self: *SamlStore, e: anytype) !SamlLoginTicketRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .provider_id = e.provider_id,
            .ticket = try self.allocator.dupe(u8, e.ticket),
            .user_id = e.user_id,
            .redirect_to = try self.allocator.dupe(u8, e.redirect_to),
            .expires_at = e.expires_at,
            .used = e.used,
        };
    }

    pub fn createTicket(self: *SamlStore, tenant_id: i64, provider_id: i64, ticket: []const u8, user_id: i64, redirect_to: []const u8, expires_at: i64, now: i64) !void {
        var row = try crud.create(self.client.saml_login_ticket, .{
            .tenant_id = tenant_id,
            .provider_id = provider_id,
            .ticket = ticket,
            .user_id = user_id,
            .redirect_to = redirect_to,
            .expires_at = expires_at,
            .used = false,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.saml_login_ticket.deinitRow(&row);
    }

    /// CAS-consume a ticket: only an unused, unexpired row is accepted.
    pub fn consumeTicket(self: *SamlStore, ticket: []const u8, now: i64) !?SamlLoginTicketRow {
        const preds = self.client.saml_login_ticket.predicates;
        var e = (try crud.first(self.client.saml_login_ticket, .{preds.ticketEQ(.{ .string = ticket })})) orelse return null;
        defer self.client.saml_login_ticket.deinitRow(&e);
        if (e.used or e.expires_at < now) return null;
        const id_q = preds.idEQ(.{ .int = e.id });
        const unused = preds.usedEQ(.{ .bool = false });
        if ((try crud.update(self.client.saml_login_ticket, .{ .used = true, .updated_at = now }, .{zent.sql.And(&id_q, &unused)})) == 0) return null; // lost the race
        return try self.dupTicket(e);
    }

    /// Insert an assertion id; false means it was already claimed (replay).
    pub fn claimAssertion(self: *SamlStore, tenant_id: i64, provider_id: i64, assertion_id: []const u8, expires_at: i64, now: i64) !bool {
        var b = try self.client.saml_assertion_replay.BulkInsert();
        defer b.deinit();
        try b.setFields(.{
            .tenant_id = tenant_id,
            .provider_id = provider_id,
            .assertion_id = assertion_id,
            .expires_at = expires_at,
            .created_at = now,
            .updated_at = now,
        });
        _ = b.SaveExec() catch |err| switch (err) {
            error.UniqueViolation => return false,
            else => return err,
        };
        return true;
    }

    pub fn purgeExpired(self: *SamlStore, now: i64) !void {
        const rp = self.client.saml_assertion_replay.predicates;
        _ = try crud.delete(self.client.saml_assertion_replay, .{rp.expires_atLT(.{ .int = now })});
        const tp = self.client.saml_login_ticket.predicates;
        _ = try crud.delete(self.client.saml_login_ticket, .{tp.expires_atLT(.{ .int = now - 3600 })});
    }
};
