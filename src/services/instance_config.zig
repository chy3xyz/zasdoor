//! Runtime overrides sourced from the active Instance config JSON.
//! Instance config is a JSON blob: { smtp_host, smtp_port, smtp_username,
//! smtp_password, smtp_from, smtp_starttls, oidc_issuer } — all optional.
const std = @import("std");

pub const Overrides = struct {
    smtp_host: ?[]const u8 = null,
    smtp_port: ?u16 = null,
    smtp_username: ?[]const u8 = null,
    smtp_password: ?[]const u8 = null,
    smtp_from: ?[]const u8 = null,
    smtp_starttls: ?bool = null,
    oidc_issuer: ?[]const u8 = null,

    pub fn deinit(self: *Overrides, a: std.mem.Allocator) void {
        if (self.smtp_host) |v| a.free(v);
        if (self.smtp_username) |v| a.free(v);
        if (self.smtp_password) |v| a.free(v);
        if (self.smtp_from) |v| a.free(v);
        if (self.oidc_issuer) |v| a.free(v);
    }
};

fn dupStr(a: std.mem.Allocator, v: std.json.Value) ![]const u8 {
    return switch (v) {
        .string => |s| a.dupe(u8, s),
        else => error.InvalidConfig,
    };
}

/// Parse an Instance.config_json blob. Unknown keys are ignored (forward
/// compatible); wrong types for known keys are rejected.
pub fn parse(a: std.mem.Allocator, json_blob: []const u8) !Overrides {
    var out = Overrides{};
    errdefer out.deinit(a);
    if (json_blob.len == 0 or std.mem.eql(u8, json_blob, "{}")) return out;
    var parsed = std.json.parseFromSlice(std.json.Value, a, json_blob, .{ .allocate = .alloc_always }) catch return error.InvalidConfig;
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidConfig,
    };
    if (obj.get("smtp_host")) |v| out.smtp_host = try dupStr(a, v);
    if (obj.get("smtp_username")) |v| out.smtp_username = try dupStr(a, v);
    if (obj.get("smtp_password")) |v| out.smtp_password = try dupStr(a, v);
    if (obj.get("smtp_from")) |v| out.smtp_from = try dupStr(a, v);
    if (obj.get("oidc_issuer")) |v| out.oidc_issuer = try dupStr(a, v);
    if (obj.get("smtp_starttls")) |v| out.smtp_starttls = switch (v) {
        .bool => |b| b,
        else => return error.InvalidConfig,
    };
    if (obj.get("smtp_port")) |v| out.smtp_port = switch (v) {
        .integer => |n| std.math.cast(u16, n) orelse return error.InvalidConfig,
        else => return error.InvalidConfig,
    };
    return out;
}

test "instance config: parse SMTP overrides and ignore unknown keys" {
    const a = std.testing.allocator;
    var o = try parse(a, "{\"smtp_host\":\"mail.example\",\"smtp_port\":587,\"smtp_starttls\":true,\"future_key\":42}");
    defer o.deinit(a);
    try std.testing.expectEqualStrings("mail.example", o.smtp_host.?);
    try std.testing.expectEqual(@as(u16, 587), o.smtp_port.?);
    try std.testing.expect(o.smtp_starttls.?);
}

test "instance config: reject wrong type for known key" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidConfig, parse(a, "{\"smtp_port\":\"not-a-number\"}"));
}
