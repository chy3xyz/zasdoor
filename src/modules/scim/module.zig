//! ZigModu module `scim`.
const zmodu = @import("zmodu");

pub const info = zmodu.api.Module{
    .name = "scim",
    .description = "SCIM 2.0 user provisioning and admin bearer-token management",
    .dependencies = &.{ "user", "iam", "audit" },
    .is_internal = false,
};

pub fn init() !void {}
pub fn deinit() void {}
