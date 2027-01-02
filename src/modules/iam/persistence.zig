//! Persistence over the zent Client for the ZenaIAM kernel.
//!
//! Results are duped into plain DTOs (like the existing user/tenant stores)
//! so the zent entity lifecycle never leaks past this boundary.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{
    model.Organization,
    model.Project,
    model.Application,
    model.Role,
    model.RoleAssignment,
    model.Session,
    model.AuthorizationCode,
    model.RefreshToken,
    model.Consent,
    model.DeviceCode,
});
pub const infos = graph.types;
/// Shared, application-wide typed client (all schemas registered in schema.zig).
pub const Client = schema.Client;

pub const OrganizationInfo = infos[0];
pub const ProjectInfo = infos[1];
pub const ApplicationInfo = infos[2];
pub const RoleInfo = infos[3];
pub const RoleAssignmentInfo = infos[4];
pub const SessionInfo = infos[5];
pub const AuthorizationCodeInfo = infos[6];
pub const RefreshTokenInfo = infos[7];
pub const ConsentInfo = infos[8];
pub const DeviceCodeInfo = infos[9];

// ── Row DTOs ────────────────────────────────────────────────────────

/// Persisted RFC 8628 device code (see model.DeviceCode).
pub const DeviceCodeRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    device_code_hash: []const u8,
    user_code: []const u8,
    scope: []const u8,
    user_id: i64,
    status: []const u8,
    expires_at: i64,
    last_polled_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: DeviceCodeRow, a: std.mem.Allocator) void {
        a.free(self.device_code_hash);
        a.free(self.user_code);
        a.free(self.scope);
        a.free(self.status);
    }
};

pub const OrganizationRow = struct {
    id: i64,
    tenant_id: i64,
    name: []const u8,
    description: []const u8,
    domain: []const u8,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: OrganizationRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.description);
        a.free(self.domain);
    }
};

pub const ProjectRow = struct {
    id: i64,
    tenant_id: i64,
    org_id: i64,
    name: []const u8,
    description: []const u8,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ProjectRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.description);
    }
};

pub const ApplicationRow = struct {
    id: i64,
    tenant_id: i64,
    project_id: i64,
    name: []const u8,
    type: []const u8,
    client_id: []const u8,
    client_secret_hash: []const u8,
    redirect_uris: []const u8,
    post_logout_redirect_uris: []const u8,
    allowed_origins: []const u8,
    grant_types: []const u8,
    response_types: []const u8,
    scopes: []const u8,
    access_token_ttl: i64,
    refresh_token_ttl: i64,
    pkce_required: bool,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ApplicationRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.type);
        a.free(self.client_id);
        a.free(self.client_secret_hash);
        a.free(self.redirect_uris);
        a.free(self.post_logout_redirect_uris);
        a.free(self.allowed_origins);
        a.free(self.grant_types);
        a.free(self.response_types);
        a.free(self.scopes);
    }
};

pub const RoleRow = struct {
    id: i64,
    tenant_id: i64,
    project_id: i64,
    key: []const u8,
    name: []const u8,
    permissions: []const u8,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: RoleRow, a: std.mem.Allocator) void {
        a.free(self.key);
        a.free(self.name);
        a.free(self.permissions);
    }
};

pub const RoleAssignmentRow = struct {
    id: i64,
    tenant_id: i64,
    user_id: i64,
    role_id: i64,
    project_id: i64,
    created_at: i64,
    updated_at: i64,
};

pub const SessionRow = struct {
    id: i64,
    tenant_id: i64,
    user_id: i64,
    client_id: i64,
    device_id: []const u8,
    ip: []const u8,
    user_agent: []const u8,
    auth_method: []const u8,
    last_seen_at: i64,
    expires_at: i64,
    revoked_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: SessionRow, a: std.mem.Allocator) void {
        a.free(self.device_id);
        a.free(self.ip);
        a.free(self.user_agent);
        a.free(self.auth_method);
    }
};

pub const AuthorizationCodeRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    code_hash: []const u8,
    redirect_uri: []const u8,
    scope: []const u8,
    nonce: []const u8,
    code_challenge: []const u8,
    code_challenge_method: []const u8,
    expires_at: i64,
    used_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: AuthorizationCodeRow, a: std.mem.Allocator) void {
        a.free(self.code_hash);
        a.free(self.redirect_uri);
        a.free(self.scope);
        a.free(self.nonce);
        a.free(self.code_challenge);
        a.free(self.code_challenge_method);
    }
};

pub const RefreshTokenRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    session_id: i64,
    token_hash: []const u8,
    scope: []const u8,
    expires_at: i64,
    revoked_at: i64,
    family_id: []const u8,
    rotated_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: RefreshTokenRow, a: std.mem.Allocator) void {
        a.free(self.token_hash);
        a.free(self.scope);
        a.free(self.family_id);
    }
};

pub const ConsentRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    scope: []const u8,
    granted_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ConsentRow, a: std.mem.Allocator) void {
        a.free(self.scope);
    }
};

pub const OrgListResult = struct {
    items: []OrganizationRow,
    total: i64,

    pub fn free(self: *OrgListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const ProjectListResult = struct {
    items: []ProjectRow,
    total: i64,

    pub fn free(self: *ProjectListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const ApplicationListResult = struct {
    items: []ApplicationRow,
    total: i64,

    pub fn free(self: *ApplicationListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const RoleListResult = struct {
    items: []RoleRow,
    total: i64,

    pub fn free(self: *RoleListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const SessionListResult = struct {
    items: []SessionRow,
    total: i64,

    pub fn free(self: *SessionListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

// ── Store ───────────────────────────────────────────────────────────

pub const IamStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) IamStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    // ── Organization ─────────────────────────────────────────

    fn dupOrg(self: *IamStore, e: anytype) !OrganizationRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .name = try self.allocator.dupe(u8, e.name),
            .description = try self.allocator.dupe(u8, e.description),
            .domain = try self.allocator.dupe(u8, e.domain),
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createOrganization(self: *IamStore, tenant_id: i64, name: []const u8, description: []const u8, domain: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.organization, .{
            .tenant_id = tenant_id,
            .name = name,
            .description = description,
            .domain = domain,
            .active = true,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.organization.deinitRow(&row);
        return row.id;
    }

    /// Tenant-scoped lookup: a row from another tenant is indistinguishable
    /// from a missing row (no cross-tenant IDOR).
    pub fn getOrganizationForTenant(self: *IamStore, id: i64, tenant_id: i64) !?OrganizationRow {
        const preds = self.client.organization.predicates;
        var e = (try crud.first(self.client.organization, .{ preds.idEQ(.{ .int = id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.organization.deinitRow(&e);
        return try self.dupOrg(e);
    }

    /// Compatibility lookup. Prefer getOrganizationForTenant when the caller
    /// knows the tenant; without a scope this returns the first matching row.
    pub fn getOrganization(self: *IamStore, id: i64) !?OrganizationRow {
        var e = (try crud.get(self.client.organization, id)) orelse return null;
        defer self.client.organization.deinitRow(&e);
        return try self.dupOrg(e);
    }

    pub fn listOrganizations(self: *IamStore, page: usize, page_size: usize, tenant_id: ?i64) !OrgListResult {
        const preds = self.client.organization.predicates;
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[0] = preds.tenant_idEQ(.{ .int = tid });
            n = 1;
        }
        var result = try crud.paginatedWithOptions(self.client.organization, preds_buf[0..n], .{ .sort_col = "id" }, page, page_size);
        defer result.deinit(infos, OrganizationInfo, self.allocator);
        var out = try self.allocator.alloc(OrganizationRow, result.items.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[i] = try self.dupOrg(e);
            i += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn deleteOrganization(self: *IamStore, id: i64) !void {
        const preds = self.client.organization.predicates;
        _ = try crud.delete(self.client.organization, .{preds.idEQ(.{ .int = id })});
    }

    // ── Project ──────────────────────────────────────────────

    fn dupProject(self: *IamStore, e: anytype) !ProjectRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .org_id = e.org_id,
            .name = try self.allocator.dupe(u8, e.name),
            .description = try self.allocator.dupe(u8, e.description),
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createProject(self: *IamStore, tenant_id: i64, org_id: i64, name: []const u8, description: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.project, .{
            .tenant_id = tenant_id,
            .org_id = org_id,
            .name = name,
            .description = description,
            .active = true,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.project.deinitRow(&row);
        return row.id;
    }

    pub fn getProjectForTenant(self: *IamStore, id: i64, tenant_id: i64) !?ProjectRow {
        const preds = self.client.project.predicates;
        var e = (try crud.first(self.client.project, .{ preds.idEQ(.{ .int = id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.project.deinitRow(&e);
        return try self.dupProject(e);
    }

    pub fn getProject(self: *IamStore, id: i64) !?ProjectRow {
        var e = (try crud.get(self.client.project, id)) orelse return null;
        defer self.client.project.deinitRow(&e);
        return try self.dupProject(e);
    }

    pub fn listProjects(self: *IamStore, page: usize, page_size: usize, tenant_id: ?i64) !ProjectListResult {
        const preds = self.client.project.predicates;
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[0] = preds.tenant_idEQ(.{ .int = tid });
            n = 1;
        }
        var result = try crud.paginatedWithOptions(self.client.project, preds_buf[0..n], .{ .sort_col = "id" }, page, page_size);
        defer result.deinit(infos, ProjectInfo, self.allocator);

        var out = try self.allocator.alloc(ProjectRow, result.items.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[i] = try self.dupProject(e);
            i += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn deleteProject(self: *IamStore, id: i64) !void {
        const preds = self.client.project.predicates;
        _ = try crud.delete(self.client.project, .{preds.idEQ(.{ .int = id })});
    }

    // ── Application ──────────────────────────────────────────

    fn dupApplication(self: *IamStore, e: anytype) !ApplicationRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .project_id = e.project_id,
            .name = try self.allocator.dupe(u8, e.name),
            .type = try self.allocator.dupe(u8, e.type),
            .client_id = try self.allocator.dupe(u8, e.client_id),
            .client_secret_hash = try self.allocator.dupe(u8, e.client_secret_hash),
            .redirect_uris = try self.allocator.dupe(u8, e.redirect_uris),
            .post_logout_redirect_uris = try self.allocator.dupe(u8, e.post_logout_redirect_uris),
            .allowed_origins = try self.allocator.dupe(u8, e.allowed_origins),
            .grant_types = try self.allocator.dupe(u8, e.grant_types),
            .response_types = try self.allocator.dupe(u8, e.response_types),
            .scopes = try self.allocator.dupe(u8, e.scopes),
            .access_token_ttl = e.access_token_ttl,
            .refresh_token_ttl = e.refresh_token_ttl,
            .pkce_required = e.pkce_required,
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createApplication(
        self: *IamStore,
        tenant_id: i64,
        project_id: i64,
        name: []const u8,
        app_type: []const u8,
        client_id: []const u8,
        secret_hash: []const u8,
        redirect_uris: []const u8,
        post_logout_redirect_uris: []const u8,
        allowed_origins: []const u8,
        grant_types: []const u8,
        response_types: []const u8,
        scopes: []const u8,
        access_token_ttl: i64,
        refresh_token_ttl: i64,
        pkce_required: bool,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.application, .{
            .tenant_id = tenant_id,
            .project_id = project_id,
            .name = name,
            .type = app_type,
            .client_id = client_id,
            .client_secret_hash = secret_hash,
            .redirect_uris = redirect_uris,
            .post_logout_redirect_uris = post_logout_redirect_uris,
            .allowed_origins = allowed_origins,
            .grant_types = grant_types,
            .response_types = response_types,
            .scopes = scopes,
            .access_token_ttl = access_token_ttl,
            .refresh_token_ttl = refresh_token_ttl,
            .pkce_required = pkce_required,
            .active = true,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.application.deinitRow(&row);
        return row.id;
    }

    pub fn getApplicationForTenant(self: *IamStore, id: i64, tenant_id: i64) !?ApplicationRow {
        const preds = self.client.application.predicates;
        var e = (try crud.first(self.client.application, .{ preds.idEQ(.{ .int = id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.application.deinitRow(&e);
        return try self.dupApplication(e);
    }

    pub fn getApplication(self: *IamStore, id: i64) !?ApplicationRow {
        var e = (try crud.get(self.client.application, id)) orelse return null;
        defer self.client.application.deinitRow(&e);
        return try self.dupApplication(e);
    }

    /// Tenant-scoped client_id lookup. client_id is globally unique in most
    /// deployments, but callers with a tenant must never resolve a foreign row.
    pub fn getApplicationByClientIdForTenant(self: *IamStore, client_id: []const u8, tenant_id: i64) !?ApplicationRow {
        const preds = self.client.application.predicates;
        var e = (try crud.first(self.client.application, .{ preds.client_idEQ(.{ .string = client_id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.application.deinitRow(&e);
        return try self.dupApplication(e);
    }

    pub fn getApplicationByClientId(self: *IamStore, client_id: []const u8) !?ApplicationRow {
        const preds = self.client.application.predicates;
        var e = (try crud.first(self.client.application, .{preds.client_idEQ(.{ .string = client_id })})) orelse return null;
        defer self.client.application.deinitRow(&e);
        return try self.dupApplication(e);
    }

    pub fn listApplicationsByProjectForTenant(self: *IamStore, project_id: i64, tenant_id: i64) !ApplicationListResult {
        const preds = self.client.application.predicates;
        var rows = try crud.all(self.client.application, .{ preds.project_idEQ(.{ .int = project_id }), preds.tenant_idEQ(.{ .int = tenant_id }) });
        defer self.client.application.deinitRows(&rows);
        var out = try self.allocator.alloc(ApplicationRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupApplication(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    /// Legacy project-scoped list. When the parent project exists, its tenant
    /// is used as an implicit scope so a guessed project_id cannot enumerate
    /// another tenant's applications. project_id == 0 keeps the unscoped
    /// behaviour for bootstrap/administrative callers.
    pub fn listApplicationsByProject(self: *IamStore, project_id: i64) !ApplicationListResult {
        if (project_id != 0) {
            if (try self.getProject(project_id)) |parent| {
                defer parent.free(self.allocator);
                return self.listApplicationsByProjectForTenant(project_id, parent.tenant_id);
            } else {
                return .{ .items = try self.allocator.alloc(ApplicationRow, 0), .total = 0 };
            }
        }
        const preds = self.client.application.predicates;
        var rows = try crud.all(self.client.application, .{preds.project_idEQ(.{ .int = project_id })});
        defer self.client.application.deinitRows(&rows);

        var out = try self.allocator.alloc(ApplicationRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupApplication(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn deleteApplication(self: *IamStore, id: i64) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const preds = tx.client.consent.predicates;
            _ = try crud.delete(tx.client.consent, .{preds.application_idEQ(.{ .int = id })});
        }
        {
            const preds = tx.client.refresh_token.predicates;
            _ = try crud.delete(tx.client.refresh_token, .{preds.application_idEQ(.{ .int = id })});
        }
        {
            const preds = tx.client.authorization_code.predicates;
            _ = try crud.delete(tx.client.authorization_code, .{preds.application_idEQ(.{ .int = id })});
        }
        {
            const preds = tx.client.device_code.predicates;
            _ = try crud.delete(tx.client.device_code, .{preds.application_idEQ(.{ .int = id })});
        }
        {
            const preds = tx.client.application.predicates;
            _ = try crud.delete(tx.client.application, .{preds.idEQ(.{ .int = id })});
        }
        try tx.commit();
    }

    // ── Role ─────────────────────────────────────────────────

    fn dupRole(self: *IamStore, e: anytype) !RoleRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .project_id = e.project_id,
            .key = try self.allocator.dupe(u8, e.key),
            .name = try self.allocator.dupe(u8, e.name),
            .permissions = try self.allocator.dupe(u8, e.permissions),
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createRole(self: *IamStore, tenant_id: i64, project_id: i64, key: []const u8, name: []const u8, permissions: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.role, .{
            .tenant_id = tenant_id,
            .project_id = project_id,
            .key = key,
            .name = name,
            .permissions = permissions,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.role.deinitRow(&row);
        return row.id;
    }

    pub fn getRoleForTenant(self: *IamStore, id: i64, tenant_id: i64) !?RoleRow {
        const preds = self.client.role.predicates;
        var e = (try crud.first(self.client.role, .{ preds.idEQ(.{ .int = id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.role.deinitRow(&e);
        return try self.dupRole(e);
    }

    pub fn getRole(self: *IamStore, id: i64) !?RoleRow {
        var e = (try crud.get(self.client.role, id)) orelse return null;
        defer self.client.role.deinitRow(&e);
        return try self.dupRole(e);
    }

    pub fn listRolesByIds(self: *IamStore, role_ids: []const i64, tenant_id: ?i64) ![]RoleRow {
        if (role_ids.len == 0) return try self.allocator.alloc(RoleRow, 0);
        var vals = try self.allocator.alloc(zent.sql.Value, role_ids.len);
        defer self.allocator.free(vals);
        for (role_ids, 0..) |id, i| vals[i] = .{ .int = id };

        const preds = self.client.role.predicates;
        var buf: [2]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.idIn(vals);
        n += 1;
        if (tenant_id) |tid| {
            buf[n] = preds.tenant_idEQ(.{ .int = tid });
            n += 1;
        }

        var rows = try crud.all(self.client.role, buf[0..n]);
        defer self.client.role.deinitRows(&rows);

        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return out;
    }

    pub fn listRolesByProjectForTenant(self: *IamStore, project_id: i64, tenant_id: i64) !RoleListResult {
        const preds = self.client.role.predicates;
        var rows = try crud.all(self.client.role, .{ preds.project_idEQ(.{ .int = project_id }), preds.tenant_idEQ(.{ .int = tenant_id }) });
        defer self.client.role.deinitRows(&rows);
        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    /// Legacy project-scoped list. Derived tenant scope from the parent
    /// project when available (see listApplicationsByProject).
    pub fn listRolesByProject(self: *IamStore, project_id: i64) !RoleListResult {
        if (project_id != 0) {
            if (try self.getProject(project_id)) |parent| {
                defer parent.free(self.allocator);
                return self.listRolesByProjectForTenant(project_id, parent.tenant_id);
            } else {
                return .{ .items = try self.allocator.alloc(RoleRow, 0), .total = 0 };
            }
        }
        const preds = self.client.role.predicates;
        var rows = try crud.all(self.client.role, .{preds.project_idEQ(.{ .int = project_id })});
        defer self.client.role.deinitRows(&rows);

        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn deleteRole(self: *IamStore, id: i64) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const apreds = tx.client.role_assignment.predicates;
            _ = try crud.delete(tx.client.role_assignment, .{apreds.role_idEQ(.{ .int = id })});
        }
        {
            const rpreds = tx.client.role.predicates;
            _ = try crud.delete(tx.client.role, .{rpreds.idEQ(.{ .int = id })});
        }
        try tx.commit();
    }

    // ── RoleAssignment ───────────────────────────────────────

    pub fn assignRole(self: *IamStore, tenant_id: i64, user_id: i64, role_id: i64, project_id: i64, now: i64) !i64 {
        var row = try crud.create(self.client.role_assignment, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .role_id = role_id,
            .project_id = project_id,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.role_assignment.deinitRow(&row);
        return row.id;
    }

    /// Returns role ids assigned to a user (optionally scoped to a project and
    /// tenant). A tenant scope must always be supplied when the caller knows
    /// it: otherwise a foreign tenant's assignment could grant local roles.
    pub fn listRoleIdsForUserForTenant(self: *IamStore, user_id: i64, project_id: ?i64, tenant_id: i64) ![]i64 {
        const preds = self.client.role_assignment.predicates;
        var buf: [3]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.tenant_idEQ(.{ .int = tenant_id });
        n += 1;
        buf[n] = preds.user_idEQ(.{ .int = user_id });
        n += 1;
        if (project_id) |pid| {
            buf[n] = preds.project_idEQ(.{ .int = pid });
            n += 1;
        }
        var q = self.client.role_assignment.Query();
        defer q.deinit();
        _ = try q.Where(buf[0..n]);
        _ = q.Select(&.{"role_id"});
        var rows = try q.All();
        defer self.client.role_assignment.deinitRows(&rows);

        var out = try self.allocator.alloc(i64, rows.items.len);
        var i: usize = 0;
        for (rows.items) |e| {
            out[i] = e.role_id;
            i += 1;
        }
        return out[0..i];
    }

    /// Compatibility wrapper (no tenant filter). Prefer the scoped variant.
    pub fn listRoleIdsForUser(self: *IamStore, user_id: i64, project_id: ?i64) ![]i64 {
        const preds = self.client.role_assignment.predicates;
        var buf: [2]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.user_idEQ(.{ .int = user_id });
        n += 1;
        if (project_id) |pid| {
            buf[n] = preds.project_idEQ(.{ .int = pid });
            n += 1;
        }
        var rows = try crud.all(self.client.role_assignment, buf[0..n]);
        defer self.client.role_assignment.deinitRows(&rows);

        var out = try self.allocator.alloc(i64, rows.items.len);
        var i: usize = 0;
        for (rows.items) |e| {
            out[i] = e.role_id;
            i += 1;
        }
        return out[0..i];
    }

    pub fn removeRoleAssignment(self: *IamStore, id: i64) !void {
        const preds = self.client.role_assignment.predicates;
        _ = try crud.delete(self.client.role_assignment, .{preds.idEQ(.{ .int = id })});
    }

    // ── Session ──────────────────────────────────────────────

    fn dupSession(self: *IamStore, e: anytype) !SessionRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .user_id = e.user_id,
            .client_id = e.client_id,
            .device_id = try self.allocator.dupe(u8, e.device_id),
            .ip = try self.allocator.dupe(u8, e.ip),
            .user_agent = try self.allocator.dupe(u8, e.user_agent),
            .auth_method = try self.allocator.dupe(u8, e.auth_method),
            .last_seen_at = e.last_seen_at,
            .expires_at = e.expires_at,
            .revoked_at = e.revoked_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createSession(
        self: *IamStore,
        tenant_id: i64,
        user_id: i64,
        client_id: i64,
        device_id: []const u8,
        ip: []const u8,
        user_agent: []const u8,
        auth_method: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.session, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .client_id = client_id,
            .device_id = device_id,
            .ip = ip,
            .user_agent = user_agent,
            .auth_method = auth_method,
            .last_seen_at = now,
            .expires_at = expires_at,
            .revoked_at = 0,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.session.deinitRow(&row);
        return row.id;
    }

    pub fn getSessionForTenant(self: *IamStore, id: i64, tenant_id: i64) !?SessionRow {
        const preds = self.client.session.predicates;
        var e = (try crud.first(self.client.session, .{ preds.idEQ(.{ .int = id }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.session.deinitRow(&e);
        return try self.dupSession(e);
    }

    pub fn getSession(self: *IamStore, id: i64) !?SessionRow {
        var e = (try crud.get(self.client.session, id)) orelse return null;
        defer self.client.session.deinitRow(&e);
        return try self.dupSession(e);
    }

    pub fn revokeSession(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.session.predicates;
        _ = try crud.update(self.client.session, .{ .revoked_at = now, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    /// Revoke all active sessions for a user (password change / logout-all).
    pub fn revokeSessionsForUser(self: *IamStore, user_id: i64, now: i64) !void {
        const preds = self.client.session.predicates;
        _ = try crud.update(self.client.session, .{ .revoked_at = now, .updated_at = now }, .{
            preds.user_idEQ(.{ .int = user_id }),
            preds.revoked_atEQ(.{ .int = 0 }),
        });
    }

    pub fn listSessionsForUserForTenant(self: *IamStore, user_id: i64, tenant_id: i64) !SessionListResult {
        const preds = self.client.session.predicates;
        var rows = try crud.all(self.client.session, .{ preds.user_idEQ(.{ .int = user_id }), preds.tenant_idEQ(.{ .int = tenant_id }) });
        defer self.client.session.deinitRows(&rows);
        var out = try self.allocator.alloc(SessionRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupSession(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn listSessionsForUser(self: *IamStore, user_id: i64) !SessionListResult {
        const preds = self.client.session.predicates;
        var rows = try crud.all(self.client.session, .{preds.user_idEQ(.{ .int = user_id })});
        defer self.client.session.deinitRows(&rows);

        var out = try self.allocator.alloc(SessionRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupSession(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    // ── AuthorizationCode ────────────────────────────────────

    fn dupAuthCode(self: *IamStore, e: anytype) !AuthorizationCodeRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .code_hash = try self.allocator.dupe(u8, e.code_hash),
            .redirect_uri = try self.allocator.dupe(u8, e.redirect_uri),
            .scope = try self.allocator.dupe(u8, e.scope),
            .nonce = try self.allocator.dupe(u8, e.nonce),
            .code_challenge = try self.allocator.dupe(u8, e.code_challenge),
            .code_challenge_method = try self.allocator.dupe(u8, e.code_challenge_method),
            .expires_at = e.expires_at,
            .used_at = e.used_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createAuthCode(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        user_id: i64,
        code_hash: []const u8,
        redirect_uri: []const u8,
        scope: []const u8,
        nonce: []const u8,
        code_challenge: []const u8,
        code_challenge_method: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.authorization_code, .{
            .tenant_id = tenant_id,
            .application_id = application_id,
            .user_id = user_id,
            .code_hash = code_hash,
            .redirect_uri = redirect_uri,
            .scope = scope,
            .nonce = nonce,
            .code_challenge = code_challenge,
            .code_challenge_method = code_challenge_method,
            .expires_at = expires_at,
            .used_at = 0,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.authorization_code.deinitRow(&row);
        return row.id;
    }

    /// Look up an authorization code by its stored (hashed) code value.
    pub fn getAuthCodeByHashForTenant(self: *IamStore, code_hash: []const u8, tenant_id: i64) !?AuthorizationCodeRow {
        const preds = self.client.authorization_code.predicates;
        var e = (try crud.first(self.client.authorization_code, .{ preds.code_hashEQ(.{ .string = code_hash }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.authorization_code.deinitRow(&e);
        return try self.dupAuthCode(e);
    }

    pub fn getAuthCodeByHash(self: *IamStore, code_hash: []const u8) !?AuthorizationCodeRow {
        const preds = self.client.authorization_code.predicates;
        var e = (try crud.first(self.client.authorization_code, .{preds.code_hashEQ(.{ .string = code_hash })})) orelse return null;
        defer self.client.authorization_code.deinitRow(&e);
        return try self.dupAuthCode(e);
    }

    /// CAS-consume an authorization code. Returns false when another request
    /// already consumed it (used_at != 0).
    pub fn consumeAuthCode(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.authorization_code.predicates;
        return (try crud.update(self.client.authorization_code, .{ .used_at = now, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.used_atEQ(.{ .int = 0 }),
        })) > 0;
    }

    pub fn purgeExpiredAuthCodes(self: *IamStore, now: i64) !void {
        const preds = self.client.authorization_code.predicates;
        _ = try crud.delete(self.client.authorization_code, .{preds.expires_atLT(.{ .int = now })});
    }

    // ── RefreshToken ─────────────────────────────────────────

    fn dupRefreshToken(self: *IamStore, e: anytype) !RefreshTokenRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .session_id = e.session_id,
            .token_hash = try self.allocator.dupe(u8, e.token_hash),
            .scope = try self.allocator.dupe(u8, e.scope),
            .expires_at = e.expires_at,
            .revoked_at = e.revoked_at,
            .family_id = try self.allocator.dupe(u8, e.family_id),
            .rotated_at = e.rotated_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createRefreshToken(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        user_id: i64,
        session_id: i64,
        token_hash: []const u8,
        family_id: []const u8,
        scope: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.refresh_token, .{
            .tenant_id = tenant_id,
            .application_id = application_id,
            .user_id = user_id,
            .session_id = session_id,
            .token_hash = token_hash,
            .family_id = family_id,
            .scope = scope,
            .expires_at = expires_at,
            .revoked_at = 0,
            .rotated_at = 0,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.refresh_token.deinitRow(&row);
        return row.id;
    }

    /// Look up a refresh token by hash WITHOUT filtering revoked/rotated rows:
    /// the caller must see an already-rotated row to detect reuse.
    pub fn findRefreshTokenByHashForTenant(self: *IamStore, token_hash: []const u8, tenant_id: i64) !?RefreshTokenRow {
        const preds = self.client.refresh_token.predicates;
        var e = (try crud.first(self.client.refresh_token, .{ preds.token_hashEQ(.{ .string = token_hash }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.refresh_token.deinitRow(&e);
        return try self.dupRefreshToken(e);
    }

    pub fn findRefreshTokenByHash(self: *IamStore, token_hash: []const u8) !?RefreshTokenRow {
        const preds = self.client.refresh_token.predicates;
        var e = (try crud.first(self.client.refresh_token, .{preds.token_hashEQ(.{ .string = token_hash })})) orelse return null;
        defer self.client.refresh_token.deinitRow(&e);
        return try self.dupRefreshToken(e);
    }

    pub fn revokeRefreshToken(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.refresh_token.predicates;
        _ = try crud.update(self.client.refresh_token, .{ .revoked_at = now, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    /// Atomically mark a refresh token as rotated away: single-use. The row is
    /// kept so a later replay of the same token is detectable as reuse. Returns
    /// false when another writer already rotated or revoked it.
    pub fn rotateRefreshToken(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.refresh_token.predicates;
        return (try crud.update(self.client.refresh_token, .{ .rotated_at = now, .revoked_at = now, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.rotated_atEQ(.{ .int = 0 }),
            preds.revoked_atEQ(.{ .int = 0 }),
        })) > 0;
    }

    /// Revoke every token in a rotation family (reuse detected).
    pub fn revokeRefreshTokenFamily(self: *IamStore, family_id: []const u8, now: i64) !void {
        if (family_id.len == 0) return;
        const preds = self.client.refresh_token.predicates;
        _ = try crud.update(self.client.refresh_token, .{ .revoked_at = now, .updated_at = now }, .{preds.family_idEQ(.{ .string = family_id })});
    }

    // ── Consent ──────────────────────────────────────────────

    fn dupConsent(self: *IamStore, e: anytype) !ConsentRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .scope = try self.allocator.dupe(u8, e.scope),
            .granted_at = e.granted_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn upsertConsent(self: *IamStore, tenant_id: i64, application_id: i64, user_id: i64, scope: []const u8, now: i64) !i64 {
        const preds = self.client.consent.predicates;
        var existing = try crud.first(self.client.consent, .{
            preds.application_idEQ(.{ .int = application_id }),
            preds.user_idEQ(.{ .int = user_id }),
        });
        if (existing) |*e| {
            defer self.client.consent.deinitRow(e);
            const id = e.id;
            _ = try crud.update(self.client.consent, .{ .scope = scope, .granted_at = now, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
            return id;
        }
        var row = try crud.create(self.client.consent, .{
            .tenant_id = tenant_id,
            .application_id = application_id,
            .user_id = user_id,
            .scope = scope,
            .granted_at = now,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.consent.deinitRow(&row);
        return row.id;
    }

    pub fn getConsentForTenant(self: *IamStore, application_id: i64, user_id: i64, tenant_id: i64) !?ConsentRow {
        const preds = self.client.consent.predicates;
        var e = (try crud.first(self.client.consent, .{
            preds.application_idEQ(.{ .int = application_id }),
            preds.user_idEQ(.{ .int = user_id }),
            preds.tenant_idEQ(.{ .int = tenant_id }),
        })) orelse return null;
        defer self.client.consent.deinitRow(&e);
        return try self.dupConsent(e);
    }

    pub fn getConsent(self: *IamStore, application_id: i64, user_id: i64) !?ConsentRow {
        const preds = self.client.consent.predicates;
        var e = (try crud.first(self.client.consent, .{
            preds.application_idEQ(.{ .int = application_id }),
            preds.user_idEQ(.{ .int = user_id }),
        })) orelse return null;
        defer self.client.consent.deinitRow(&e);
        return try self.dupConsent(e);
    }

    // ── DeviceCode (RFC 8628) ────────────────────────────────

    fn dupDeviceCode(self: *IamStore, e: anytype) !DeviceCodeRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .device_code_hash = try self.allocator.dupe(u8, e.device_code_hash),
            .user_code = try self.allocator.dupe(u8, e.user_code),
            .scope = try self.allocator.dupe(u8, e.scope),
            .user_id = e.user_id,
            .status = try self.allocator.dupe(u8, e.status),
            .expires_at = e.expires_at,
            .last_polled_at = e.last_polled_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createDeviceCode(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        device_code_hash: []const u8,
        user_code: []const u8,
        scope: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.device_code, .{
            .tenant_id = tenant_id,
            .application_id = application_id,
            .device_code_hash = device_code_hash,
            .user_code = user_code,
            .scope = scope,
            .user_id = 0,
            .status = "pending",
            .expires_at = expires_at,
            .last_polled_at = 0,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.device_code.deinitRow(&row);
        return row.id;
    }

    pub fn getDeviceCodeByHashForTenant(self: *IamStore, device_code_hash: []const u8, tenant_id: i64) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{ preds.device_code_hashEQ(.{ .string = device_code_hash }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.device_code.deinitRow(&e);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByHash(self: *IamStore, device_code_hash: []const u8) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{preds.device_code_hashEQ(.{ .string = device_code_hash })})) orelse return null;
        defer self.client.device_code.deinitRow(&e);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByUserCodeForTenant(self: *IamStore, user_code: []const u8, tenant_id: i64) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{ preds.user_codeEQ(.{ .string = user_code }), preds.tenant_idEQ(.{ .int = tenant_id }) })) orelse return null;
        defer self.client.device_code.deinitRow(&e);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByUserCode(self: *IamStore, user_code: []const u8) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{preds.user_codeEQ(.{ .string = user_code })})) orelse return null;
        defer self.client.device_code.deinitRow(&e);
        return try self.dupDeviceCode(e);
    }

    /// Move a pending device code to approved/denied (user-code confirmation).
    /// Returns false if the code was already resolved or consumed.
    pub fn resolveDeviceCode(self: *IamStore, id: i64, status: []const u8, user_id: i64, now: i64) !bool {
        const preds = self.client.device_code.predicates;
        return (try crud.update(self.client.device_code, .{ .status = status, .user_id = user_id, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.statusEQ(.{ .string = "pending" }),
        })) > 0;
    }

    pub fn touchDeviceCode(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.device_code.predicates;
        _ = try crud.update(self.client.device_code, .{ .last_polled_at = now, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    /// Single-use: the token grant marks the code used. Returns false unless
    /// the code was still approved at update time.
    pub fn consumeDeviceCode(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.device_code.predicates;
        return (try crud.update(self.client.device_code, .{ .status = "used", .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.statusEQ(.{ .string = "approved" }),
        })) > 0;
    }

    pub fn purgeExpiredDeviceCodes(self: *IamStore, now: i64) !void {
        const preds = self.client.device_code.predicates;
        _ = try crud.delete(self.client.device_code, .{preds.expires_atLT(.{ .int = now })});
    }
};
