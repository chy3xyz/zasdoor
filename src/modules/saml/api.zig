//! SAML 2.0 SP HTTP API (server-root protocol endpoints + exchange).
const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;
const mw = @import("../../middleware/auth.zig");
const service = @import("service.zig");
const config = @import("config.zig");
const idp_persist = @import("../mfa/persistence.zig");
const user_persist = @import("../user/persistence.zig");
const audit_svc = @import("../audit/service.zig");
const xml = @import("xml.zig");
const pem = @import("pem.zig");
const dsig = @import("dsig.zig");

pub fn SamlApi(comptime Service: type, comptime UserService: type) type {
    return struct {
        const Self = @This();
        svc: *Service,
        mfa_store: *idp_persist.MfaStore,
        users: *UserService,
        default_tenant_id: i64,
        audit: ?*audit_svc.AuditService = null,

        pub fn init(svc: *Service, mfa_store: *idp_persist.MfaStore, users: *UserService, default_tenant_id: i64) Self {
            return .{ .svc = svc, .mfa_store = mfa_store, .users = users, .default_tenant_id = default_tenant_id };
        }

        const LoadedProvider = struct {
            tenant_id: i64,
            cfg: config.SamlConfig,

            fn deinit(self: *LoadedProvider) void {
                self.cfg.deinit();
            }
        };

        pub fn registerRoutes(self: *Self, root: *http.Server, v1: anytype) !void {
            try root.addRoute(.{ .method = .GET, .path = "saml/{id}/metadata", .handler = metadata, .user_data = @ptrCast(@alignCast(self)) });
            try root.addRoute(.{ .method = .GET, .path = "saml/{id}/login", .handler = login, .user_data = @ptrCast(@alignCast(self)) });
            try root.addRoute(.{ .method = .POST, .path = "saml/{id}/acs", .handler = acs, .user_data = @ptrCast(@alignCast(self)) });
            try root.addRoute(.{ .method = .GET, .path = "saml/{id}/acs", .handler = acsGet, .user_data = @ptrCast(@alignCast(self)) });
            try v1.post("/auth/saml/exchange", exchange, @ptrCast(@alignCast(self)));
        }

        fn selfFrom(ctx: *http.Context) !*Self {
            return @ptrCast(@alignCast(ctx.user_data orelse return error.MissingHandlerState));
        }

        fn loadConfig(self: *Self, provider_id: i64) !?LoadedProvider {
            const row = (try self.mfa_store.getIdp(provider_id)) orelse return null;
            defer row.free(self.mfa_store.allocator);
            if (!row.enabled) return null;
            if (!std.ascii.eqlIgnoreCase(row.provider_type, "saml")) return null;
            const cfg = config.fromJson(self.svc.allocator, row.config) catch return null;
            return .{ .tenant_id = row.tenant_id, .cfg = cfg };
        }

        fn metadata(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const id = ctx.paramInt(i64, "id") catch {
                ctx.status_code = 404;
                return;
            };
            var cfg = (try self.loadConfig(id)) orelse {
                ctx.status_code = 404;
                return;
            };
            defer cfg.deinit();
            const meta_xml = try self.svc.metadataXml(id);
            defer self.svc.allocator.free(meta_xml);
            try ctx.setHeader("Content-Type", "application/samlmetadata+xml; charset=utf-8");
            try ctx.setHeader("Cache-Control", "public, max-age=300");
            try ctx.text(200, meta_xml);
        }

        fn login(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const id = ctx.paramInt(i64, "id") catch {
                ctx.status_code = 404;
                return;
            };
            var loaded = (try self.loadConfig(id)) orelse {
                ctx.status_code = 404;
                return;
            };
            defer loaded.deinit();
            const cfg = &loaded.cfg;
            const redirect_to = ctx.queryParam("redirect_to") orelse "/";
            if (redirect_to.len > 1024 or !std.mem.startsWith(u8, redirect_to, "/") or std.mem.startsWith(u8, redirect_to, "//")) {
                ctx.status_code = 400;
                return;
            }
            // request id doubles as RelayState and FederatedState.state.
            var idbuf: [16]u8 = undefined;
            std.Io.randomSecure(self.svc.io, &idbuf) catch {
                ctx.status_code = 500;
                return;
            };
            var hexbuf: [32]u8 = undefined;
            const hexchars = "0123456789abcdef";
            for (&idbuf, 0..) |b, i| {
                hexbuf[i * 2] = hexchars[b >> 4];
                hexbuf[i * 2 + 1] = hexchars[b & 0xf];
            }
            const state = try std.fmt.allocPrint(self.svc.allocator, "_{s}", .{&hexbuf});
            defer self.svc.allocator.free(state);
            const now = zmodu.time.wallClockSeconds(self.svc.io);
            _ = try self.mfa_store.createFederatedState(loaded.tenant_id, id, state, redirect_to, now + 600, now);
            const req_b64 = try self.svc.buildAuthnRequestForProvider(id, cfg.sso_url, state, now, cfg.name_id_format);
            defer self.svc.allocator.free(req_b64);
            const req_enc = try urlEncodeComponent(self.svc.allocator, req_b64);
            defer self.svc.allocator.free(req_enc);
            const state_enc = try urlEncodeComponent(self.svc.allocator, state);
            defer self.svc.allocator.free(state_enc);
            const sep: []const u8 = if (std.mem.indexOfScalar(u8, cfg.sso_url, '?') != null) "&" else "?";
            const url = try std.fmt.allocPrint(self.svc.allocator, "{s}{s}SAMLRequest={s}&RelayState={s}", .{ cfg.sso_url, sep, req_enc, state_enc });
            defer self.svc.allocator.free(url);
            try ctx.setHeader("Location", url);
            try ctx.setHeader("Cache-Control", "no-store");
            try ctx.text(302, "");
        }

        fn acsGet(ctx: *http.Context) !void {
            ctx.status_code = 405;
            try ctx.text(405, "Method Not Allowed");
        }

        /// Assertion Consumer Service: verify the enveloped signature against
        /// pinned certs, extract facts, claim the assertion id once and issue
        /// a one-time ticket for the SPA exchange.
        fn acs(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            try ctx.setHeader("Cache-Control", "no-store");
            const id = ctx.paramInt(i64, "id") catch {
                ctx.status_code = 404;
                return;
            };
            var loaded = (try self.loadConfig(id)) orelse {
                ctx.status_code = 404;
                return;
            };
            defer loaded.deinit();
            const cfg = &loaded.cfg;
            const tenant_id = loaded.tenant_id;

            const raw_b64 = ctx.formValue("SAMLResponse") orelse {
                ctx.status_code = 400;
                return;
            };
            const relay = ctx.formValue("RelayState");
            const dec = std.base64.standard.Decoder;
            const n = dec.calcSizeForSlice(raw_b64) catch {
                ctx.status_code = 400;
                return;
            };
            if (n > cfg.max_assertion_bytes) {
                ctx.status_code = 413;
                return;
            }
            const xml_bytes = self.svc.allocator.alloc(u8, n) catch {
                ctx.status_code = 500;
                return;
            };
            defer self.svc.allocator.free(xml_bytes);
            dec.decode(xml_bytes, raw_b64) catch {
                ctx.status_code = 400;
                return;
            };
            var doc = xml.parse(self.svc.allocator, xml_bytes, .{ .max_bytes = cfg.max_assertion_bytes }) catch {
                ctx.status_code = 400;
                return;
            };
            defer doc.deinit();

            // Decode pinned certificates (PEM -> DER) and verify SignedInfo.
            var pins = std.ArrayList(pem.Pin).empty;
            defer {
                for (pins.items) |p| p.free(self.svc.allocator);
                pins.deinit(self.svc.allocator);
            }
            for (cfg.pinned_certs) |pem_text| {
                const pin = pem.decodeCertificate(self.svc.allocator, pem_text) catch {
                    ctx.status_code = 500; // bad configuration, not a client error
                    return;
                };
                pins.append(self.svc.allocator, pin) catch {
                    pin.free(self.svc.allocator);
                    ctx.status_code = 500;
                    return;
                };
            }
            var ders = std.ArrayList([]const u8).empty;
            defer ders.deinit(self.svc.allocator);
            for (pins.items) |p| ders.append(self.svc.allocator, p.der) catch {
                ctx.status_code = 500;
                return;
            };
            dsig.verifySignature(self.svc.allocator, doc.root, ders.items, false) catch {
                ctx.status_code = 400;
                return;
            };
            // Verify each Reference digest over the canonicalized element
            // (with the enveloped Signature removed) before trusting any facts.
            dsig.verifyReferences(self.svc.allocator, doc.root) catch {
                ctx.status_code = 400;
                return;
            };

            // RelayState is mandatory: unsolicited responses are refused.
            const state = relay orelse {
                ctx.status_code = 400;
                return;
            };
            var redirect_to: []const u8 = "/";
            var redirect_owned: ?[]const u8 = null;
            defer if (redirect_owned) |r| self.svc.allocator.free(r);
            {
                const row = self.mfa_store.findFederatedState(state) catch {
                    ctx.status_code = 400;
                    return;
                };
                if (row == null) {
                    ctx.status_code = 400;
                    return;
                }
                var st = row.?;
                defer st.free(self.svc.allocator);
                if (st.provider_id != id or st.used or st.expires_at < zmodu.time.wallClockSeconds(self.svc.io)) {
                    ctx.status_code = 400;
                    return;
                }
                const consumed = self.mfa_store.markFederatedStateUsed(st.id, zmodu.time.wallClockSeconds(self.svc.io)) catch {
                    ctx.status_code = 500;
                    return;
                };
                if (!consumed) {
                    ctx.status_code = 400; // concurrent login already consumed the state
                    return;
                }
                if (st.redirect_to.len > 0 and std.mem.startsWith(u8, st.redirect_to, "/") and !std.mem.startsWith(u8, st.redirect_to, "//")) {
                    redirect_owned = try self.svc.allocator.dupe(u8, st.redirect_to);
                    redirect_to = redirect_owned.?;
                }
            }

            var facts = self.svc.extractAssertion(doc.root, cfg) catch {
                ctx.status_code = 400;
                return;
            };
            defer facts.deinit(self.svc.allocator);
            // Issuer / Audience / Recipient / time window / InResponseTo.
            service.validateAssertion(self.svc, &facts, doc.root, cfg, zmodu.time.wallClockSeconds(self.svc.io), relay) catch {
                ctx.status_code = 400;
                return;
            };

            const now = zmodu.time.wallClockSeconds(self.svc.io);
            // Replay protection must key on the unique Assertion/@ID (never NameID,
            // otherwise the same user cannot sign in again within the replay window).
            const replay_key = if (facts.assertion_id.len > 0) facts.assertion_id else state;
            if (!(try self.svc.store.claimAssertion(tenant_id, id, replay_key, now + 300, now))) {
                ctx.status_code = 400;
                return;
            }

            // Resolve local user: (1) existing IdentityLink by (provider_id, NameID),
            // (2) tenant-scoped email match + link, (3) JIT federated user creation + link.
            const user_id: i64 = blk: {
                if (try self.mfa_store.findIdentityLink(id, facts.name_id)) |link| {
                    defer link.free(self.mfa_store.allocator);
                    break :blk link.user_id;
                }
                const raw_email = if (facts.email.len > 0) facts.email else facts.name_id;
                if (raw_email.len == 0 or std.mem.indexOfScalar(u8, raw_email, '@') == null) {
                    ctx.status_code = 400;
                    return;
                }
                const norm_email = std.ascii.allocLowerString(self.svc.allocator, raw_email) catch {
                    ctx.status_code = 500;
                    return;
                };
                defer self.svc.allocator.free(norm_email);

                if (try self.mfa_store.findUserIdByEmail(norm_email, tenant_id)) |existing_uid| {
                    _ = self.mfa_store.createIdentityLink(tenant_id, id, existing_uid, facts.name_id, norm_email, now) catch {};
                    break :blk existing_uid;
                }
                const display_name = if (facts.name.len > 0) facts.name else norm_email;
                const new_uid = self.users.store.createUser(display_name, norm_email, user_persist.FEDERATED_PASSWORD_MARKER, true, false, tenant_id, now) catch {
                    ctx.status_code = 500;
                    return;
                };
                _ = self.mfa_store.createIdentityLink(tenant_id, id, new_uid, facts.name_id, norm_email, now) catch {};
                break :blk new_uid;
            };

            var ticket_bytes: [32]u8 = undefined;
            std.Io.randomSecure(self.svc.io, &ticket_bytes) catch {
                ctx.status_code = 500;
                return;
            };
            const hexchars = "0123456789abcdef";
            var ticket_hex: [64]u8 = undefined;
            for (ticket_bytes, 0..) |b, i| {
                ticket_hex[i * 2] = hexchars[b >> 4];
                ticket_hex[i * 2 + 1] = hexchars[b & 0xf];
            }
            try self.svc.store.createTicket(tenant_id, id, &ticket_hex, user_id, redirect_to, now + 60, now);
            if (self.audit) |a| {
                a.log(user_id, facts.name_id, "saml.login", "idp", id, "", zmodu.http.RequestUtil.getRealIp(ctx), true, tenant_id);
            }
            const loc = try std.fmt.allocPrint(self.svc.allocator, "{s}/saml/complete?ticket={s}", .{ self.svc.app_host, &ticket_hex });
            defer self.svc.allocator.free(loc);
            try ctx.setHeader("Location", loc);
            try ctx.text(303, "");
        }

        /// Exchange a one-time SAML ticket for the normal platform JWT.
        fn exchange(ctx: *http.Context) !void {
            const self = selfFrom(ctx) catch {
                ctx.status_code = 500;
                return;
            };
            const Req = struct { ticket: []const u8 };
            const req = ctx.bindJsonLoose(Req) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.ticket);
            const row_opt = self.svc.store.consumeTicket(req.ticket, zmodu.time.wallClockSeconds(self.svc.io)) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            const ticket = row_opt orelse {
                try ctx.sendErrorResponse(400, 400, "登录凭证无效或已过期");
                return;
            };
            defer ticket.free(self.svc.allocator);
            const row_opt2 = self.users.getUserById(ticket.user_id) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            const user = row_opt2 orelse {
                try ctx.sendErrorResponse(400, 400, "登录凭证无效或已过期");
                return;
            };
            defer user.free(self.users.store.allocator);
            var idbuf: [32]u8 = undefined;
            const uid_str = try std.fmt.bufPrint(&idbuf, "{d}", .{user.id});
            var tbuf: [32]u8 = undefined;
            const tenant_str = try std.fmt.bufPrint(&tbuf, "{d}", .{user.tenant_id});
            const roles: []const []const u8 = if (user.admin) &[_][]const u8{"admin"} else &[_][]const u8{"user"};
            const token = self.users.sec.module.generateTokenWithTenantAndVersion(uid_str, roles, tenant_str, user.token_version) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            defer self.users.sec.module.allocator.free(token);
            try ctx.jsonStruct(200, .{
                .code = 0,
                .msg = "登录成功",
                .data = .{
                    .token = token,
                    .user = .{ .id = user.id, .name = user.name, .email = user.email, .admin = user.admin, .tenant_id = user.tenant_id },
                    .redirect_to = ticket.redirect_to,
                },
            });
        }
    };
}

/// RFC 3986 percent-encoding for URL query parameter values (e.g. Base64
/// SAMLRequest containing '+', '/', '=').
pub fn urlEncodeComponent(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);
    const hex = "0123456789ABCDEF";
    for (input) |c| {
        const unreserved = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
        if (unreserved) {
            try out.append(allocator, c);
        } else {
            try out.appendSlice(allocator, &.{ '%', hex[c >> 4], hex[c & 0x0f] });
        }
    }
    return out.toOwnedSlice(allocator);
}

test "saml api: urlEncodeComponent escapes base64 query chars" {
    const encoded = try urlEncodeComponent(std.testing.allocator, "abc+123/XYZ==");
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings("abc%2B123%2FXYZ%3D%3D", encoded);
}
