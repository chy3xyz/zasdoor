//! SCIM 2.0 domain types (minimal, fail-closed user provisioning).
//!
//! The only persistent table is `ScimToken`: a bearer credential stored as a
//! hash. The other types are wire-level protocol DTOs and parsed inputs.
//! No `active` column is added to the User schema: deactivation is reflected
//! by bumping the user's `token_version` (which invalidates every JWT) and by
//! revoking all persisted IAM sessions. Provisioning clients that need the
//! state can record it out of band; reactivation is implicit on next login.

const zent = @import("zent");
const field = zent.core.field;
const Schema = zent.core.schema.Schema;

/// Dedicated SCIM bearer token. Only the hash is stored; the raw secret is
/// returned once by `ScimService.createToken` and never persisted.
pub const ScimToken = Schema("ScimToken", .{
    .fields = &.{
        field.Int("tenant_id").Default(1),
        field.String("token_hash").Unique().Sensitive(),
        field.Bool("enabled").Default(true),
        // created_at is supplied by TimeMixin; no column duplication.
    },
    .mixins = &.{zent.core.mixin.TimeMixin},
});

/// RFC 7643 core User resource, restricted to the fields this module owns.
pub const ScimUser = struct {
    id: []const u8,
    user_name: []const u8,
    display_name: []const u8,
    active: bool,
};

/// Parsed POST /Users input. The only required SCIM attribute is userName.
pub const CreateUserInput = struct {
    user_name: []const u8,
    display_name: []const u8,
    active: bool,
};

/// Parsed PATCH /Users/{id} input: only `replace active` operations are
/// supported; any other path/value is rejected as malformed (400).
pub const PatchUserInput = struct {
    active: bool,
};

/// SCIM filter parsed from `?filter=userName eq "x"`. Only equality on
/// userName is supported (case-insensitive, per RFC 7644).
pub const UserNameFilter = struct {
    user_name: []const u8,
};

/// Error schema identifiers (RFC 7644 section 3.12).
pub const scim_type_error = "urn:ietf:params:scim:api:messages:2.0:Error";
pub const scim_type_list = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const scim_schema_user = "urn:ietf:params:scim:schemas:core:2.0:User";
