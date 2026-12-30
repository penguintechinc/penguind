//! Typed views of the Elder responses this client reads, mirroring the
//! handlers' actual JSON (`apps/api/main.py`, `api/v1/sso.py`,
//! `api/v1/portal_auth.py`, `api/v1/profile.py`, `modules/issues`).
//! Unknown fields are ignored so server additions never break decoding.

use serde::{Deserialize, Serialize};

use crate::jwt::Principal;

/// `GET /healthz` -> `{"status":"healthy","service":"elder"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// `"healthy"` when the API is up.
    pub status: String,
    /// Service name (`"elder"`).
    pub service: String,
}

/// `GET /api/v1/status` (unauthenticated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatus {
    /// `"operational"` when serving.
    pub status: String,
    /// Service name (`"elder"`).
    pub service: String,
    /// Deployed `APP_VERSION`.
    pub version: String,
    /// Deployment environment name (the server may send `null`).
    #[serde(default)]
    pub environment: Option<String>,
}

/// `GET /api/v1/sso/oidc/authorize/<idp>` -> the IdP URL plus the state to
/// check on the redirect back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    /// The IdP authorization URL the user opens in a browser.
    pub authorization_url: String,
    /// The CSRF `state` Elder embedded in the URL.
    pub state: String,
}

/// Profile fields of `GET /api/v1/profile/me` (identity principal) and
/// `GET /api/v1/portal-auth/me` (portal principal). The two handlers return
/// different supersets, so every non-universal field is optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Numeric id within the principal's own table (identities or portal_users).
    pub id: i64,
    /// Username (portal users fall back to their email).
    #[serde(default)]
    pub username: Option<String>,
    /// Email address.
    #[serde(default)]
    pub email: Option<String>,
    /// Display name.
    #[serde(default)]
    pub full_name: Option<String>,
    /// Whether the account is active.
    #[serde(default)]
    pub is_active: Option<bool>,
    /// Tenant id (portal handler only; identity tokens carry it in the JWT).
    #[serde(default)]
    pub tenant_id: Option<i64>,
    /// Portal tenant role.
    #[serde(default)]
    pub tenant_role: Option<String>,
    /// Portal global role.
    #[serde(default)]
    pub global_role: Option<String>,
    /// Identity superuser flag (profile handler only).
    #[serde(default)]
    pub is_superuser: Option<bool>,
    /// Organization id.
    #[serde(default)]
    pub organization_id: Option<i64>,
    /// Organization name.
    #[serde(default)]
    pub organization_name: Option<String>,
    /// How the account authenticates (`local`, `oidc`, ...).
    #[serde(default)]
    pub auth_provider: Option<String>,
}

/// A profile together with which principal kind produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Whoami {
    /// Which Elder principal table `profile.id` belongs to.
    pub principal: Principal,
    /// The decoded profile.
    #[serde(flatten)]
    pub profile: Profile,
}

/// One issue (`IssueDTO`, with status/priority/type lower-cased by the
/// handler). Datetimes are kept as the server's strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    /// Issue id.
    pub id: i64,
    /// Title.
    pub title: String,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// `open`, `in_progress`, `closed`, ...
    pub status: String,
    /// `low`, `medium`, `high`, `critical`.
    pub priority: String,
    /// Issue type.
    #[serde(default)]
    pub issue_type: Option<String>,
    /// Reporting identity id.
    #[serde(default)]
    pub reporter_id: Option<i64>,
    /// Assignee id (an `identities.id` or organization id per `assignee_type`).
    #[serde(default)]
    pub assignee_id: Option<i64>,
    /// `identity` or `org_unit` when an assignee is set.
    #[serde(default)]
    pub assignee_type: Option<String>,
    /// Incident flag (0/1).
    #[serde(default)]
    pub is_incident: Option<i64>,
    /// Category.
    #[serde(default)]
    pub category: Option<String>,
    /// Creation time as sent by the server.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last update time as sent by the server.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Due date, when set.
    #[serde(default)]
    pub due_date: Option<String>,
    /// Close time, when closed.
    #[serde(default)]
    pub closed_at: Option<String>,
    /// Public village id.
    #[serde(default)]
    pub village_id: Option<String>,
}

/// `PaginatedResponse`: `{items,total,page,per_page,pages}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paginated<T> {
    /// This page's items.
    pub items: Vec<T>,
    /// Total matching rows.
    pub total: i64,
    /// 1-based page number.
    pub page: i64,
    /// Page size.
    pub per_page: i64,
    /// Total page count.
    pub pages: i64,
}

/// Filters for `GET /api/v1/issues`. Unset fields are not sent. The tenant is
/// never a filter: it comes from the JWT.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssueQuery {
    /// `assignee_id` filter.
    pub assignee_id: Option<i64>,
    /// `status` filter (the server upper-cases it).
    pub status: Option<String>,
    /// `priority` filter (the server upper-cases it).
    pub priority: Option<String>,
    /// 1-based page.
    pub page: Option<u32>,
    /// Page size.
    pub per_page: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A portal `/me` body (extra keys, no `is_superuser`) decodes.
    #[test]
    fn profile_decodes_the_portal_shape_and_ignores_extras() {
        let body = serde_json::json!({
            "id": 7, "username": "a@b.c", "email": "a@b.c", "full_name": null,
            "tenant_id": 1, "tenant_role": "admin", "global_role": null,
            "permissions": ["x"], "mfa_enabled": false
        });
        let profile: Profile = serde_json::from_value(body).expect("decode");
        assert_eq!(profile.id, 7);
        assert_eq!(profile.tenant_role.as_deref(), Some("admin"));
        assert_eq!(profile.is_superuser, None);
    }

    /// `Whoami` serialises the principal beside the flattened profile.
    #[test]
    fn whoami_flattens_profile_with_principal() {
        let profile: Profile = serde_json::from_value(serde_json::json!({"id": 3})).unwrap();
        let who = Whoami {
            principal: Principal::Portal,
            profile,
        };
        let v = serde_json::to_value(&who).unwrap();
        assert_eq!(v["principal"], "portal_user");
        assert_eq!(v["id"], 3);
    }
}
