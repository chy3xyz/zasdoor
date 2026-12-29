//! ZigModu module `saml`.
const zmodu = @import("zmodu");

pub const info = zmodu.api.Module{
    .name = "saml",
    .description = "SAML 2.0 Service Provider (metadata, AuthnRequest, XML-DSig ACS)",
    .dependencies = &.{ "mfa", "user", "audit" },
    .is_internal = false,
};

pub fn init() !void {}
pub fn deinit() void {}
