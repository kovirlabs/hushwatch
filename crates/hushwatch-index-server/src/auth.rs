//! Users, from a file of `name:role:password` lines, and HTTP basic
//! authentication.

use base64::Engine;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Everything in the indices, but not the record of devices.
    Admin,
    /// Searches, and looks at devices.
    Reader,
    /// What a reader may do, and naming, confirming and deleting devices.
    Owner,
    /// The engine: what an admin may do, and reporting about devices.
    Engine,
}

impl Role {
    /// Whether it may write to indices.
    pub fn writes(self) -> bool {
        matches!(self, Role::Admin | Role::Engine)
    }
}

#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub role: Role,
    password: String,
}

#[derive(Clone, Debug, Default)]
pub struct Users(Vec<User>);

/// Shortest password that is accepted.
const MIN_PASSWORD: usize = 12;

impl Users {
    pub fn parse(s: &str) -> Result<Users, String> {
        let mut out: Vec<User> = Vec::new();
        for (n, line) in s.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = |why: &str| format!("users file, line {}: {why}", n + 1);
            let mut p = line.splitn(3, ':');
            let (Some(name), Some(role), Some(password)) = (p.next(), p.next(), p.next()) else {
                return Err(bad("expected name:role:password"));
            };
            let role = match role {
                "admin" => Role::Admin,
                "reader" => Role::Reader,
                "owner" => Role::Owner,
                "engine" => Role::Engine,
                _ => return Err(bad("the role must be admin, reader, owner or engine")),
            };
            if password.len() < MIN_PASSWORD {
                return Err(bad("the password must be at least 12 characters"));
            }
            if name.is_empty() || out.iter().any(|u| u.name == name) {
                return Err(bad("the name is empty or used twice"));
            }
            out.push(User {
                name: name.into(),
                role,
                password: password.into(),
            });
        }
        if out.is_empty() {
            return Err("the users file names no user".into());
        }
        Ok(Users(out))
    }

    /// The user an `Authorization` header stands for.
    pub fn check(&self, header: Option<&str>) -> Option<&User> {
        let b = header?
            .split_once(' ')
            .filter(|(k, _)| k.eq_ignore_ascii_case("basic"))?
            .1;
        let b = base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .ok()?;
        let s = String::from_utf8(b).ok()?;
        let (name, password) = s.split_once(':')?;
        // Every password is compared, so the time does not say which names exist.
        let mut found = None;
        for u in &self.0 {
            let same = u.password.as_bytes().ct_eq(password.as_bytes())
                & u.name.as_bytes().ct_eq(name.as_bytes());
            if bool::from(same) {
                found = Some(u);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_and_headers() {
        let u = Users::parse("# x\nadmin:admin:long-enough:pw\nview:reader:another-long-one\n")
            .unwrap();
        let h = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        assert_eq!(
            u.check(Some(&h("admin:long-enough:pw"))).unwrap().role,
            Role::Admin
        );
        assert_eq!(
            u.check(Some(&h("view:another-long-one"))).unwrap().role,
            Role::Reader
        );
        for bad in [
            "admin:nope",
            "view:long-enough:pw",
            "x:long-enough:pw",
            "admin",
        ] {
            assert!(u.check(Some(&h(bad))).is_none(), "{bad}");
        }
        assert!(u.check(None).is_none() && u.check(Some("Bearer x")).is_none());
        for bad in ["", "a:admin:short", "a:root:long-enough-pw", "a:admin"] {
            assert!(Users::parse(bad).is_err(), "{bad}");
        }
    }
}
