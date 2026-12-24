//! The calls the dashboard's security plug-in makes. There is one tenant
//! and two roles; users are managed in the users file, not here.

use crate::auth::Role;
use crate::http::{Call, Reply};
use hushwatch_index_store::{Error, Result};
use serde_json::json;

pub fn route(c: &Call, path: &[&str]) -> Result<Reply> {
    let u = &c.user;
    let admin = u.role == Role::Admin;
    let backend = if admin { "admin" } else { "readall" };
    let roles = if admin {
        json!(["own_index", "all_access"])
    } else {
        json!(["own_index", "readall"])
    };
    let tenants = json!({"global_tenant": true, u.name.clone(): true});
    let name = format!(
        "User [name={}, backend_roles=[{backend}], requestedTenant=null]",
        u.name
    );
    if c.method != "GET" {
        return Err(Error::unsupported(
            "changing users or roles over HTTP; edit the users file",
        ));
    }
    Ok(Reply::ok(match path {
        ["authinfo"] => json!({
            "user": name, "user_name": u.name, "user_requested_tenant": null, "remote_address": "",
            "backend_roles": [backend], "custom_attribute_names": [], "roles": roles, "tenants": tenants,
            "principal": null, "peer_certificates": "0", "sso_logout_url": null,
        }),
        ["api", "account"] => json!({
            "user_name": u.name, "is_reserved": true, "is_hidden": false, "is_internal_user": true,
            "user_requested_tenant": null, "backend_roles": [backend], "custom_attribute_names": [],
            "tenants": tenants, "roles": roles,
        }),
        // No access to the user and role pages: there is nothing to manage.
        ["api", "permissionsinfo"] => {
            json!({"user": name, "user_name": u.name, "has_api_access": false, "disabled_endpoints": {}})
        }
        ["dashboardsinfo"] | ["kibanainfo"] => json!({
            "user_name": u.name, "not_fail_on_forbidden_enabled": false, "opensearch_dashboards_mt_enabled": false,
            "opensearch_dashboards_index": ".kibana", "opensearch_dashboards_server_user": "kibanaserver",
            "multitenancy_enabled": false, "private_tenant_enabled": false, "default_tenant": "",
            "sign_in_options": ["BASIC"], "password_validation_error_message": "Passwords are set in the users file.",
            "password_validation_regex": ".{12,}",
        }),
        ["tenantinfo"] => json!({}),
        ["health"] => json!({"message": null, "mode": "strict", "status": "UP"}),
        p => {
            return Err(Error::unsupported(format!(
                "the security call [{}]",
                p.join("/")
            )));
        }
    }))
}
