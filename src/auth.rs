use std::fmt;

use subtle::ConstantTimeEq;

/// A credential that never shows up in logs.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(v: impl Into<Vec<u8>>) -> Self {
        Self(v.into())
    }

    /// Raw bytes of the secret. Only for feeding cryptographic primitives.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub password: Secret,
}

/// An empty user list means authentication is disabled.
#[derive(Debug, Clone, Default)]
pub struct Authenticator {
    users: Vec<User>,
}

impl Authenticator {
    pub fn new(users: Vec<User>) -> Self {
        Self { users }
    }

    pub fn required(&self) -> bool {
        !self.users.is_empty()
    }

    pub fn verify(&self, name: &[u8], password: &[u8]) -> bool {
        // Visit every user so timing does not reveal which name matched.
        let mut ok = subtle::Choice::from(0);
        for u in &self.users {
            ok |= u.name.as_bytes().ct_eq(name) & u.password.0.as_slice().ct_eq(password);
        }
        ok.into()
    }
}
