// Copyright 2020-2022 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Borrowed user credentials for built-in or external nonce signers.

#[cfg(feature = "nkeys")]
use nkeys::KeyPair;
#[cfg(feature = "nkeys")]
use std::{io, path::Path};

/// User JWT and encoded seed borrowed from one decorated credentials document.
///
/// Parsing does not copy secrets or initialize a regular-expression cache. The caller
/// owns the document's lifetime and clearing; an external signer can decode the seed
/// without enabling this client's cryptographic backend.
pub struct UserCredentials<'a> {
    jwt: &'a str,
    seed: &'a str,
}

impl std::fmt::Debug for UserCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredentials").finish_non_exhaustive()
    }
}

/// A credentials document does not contain a complete required section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialsError {
    /// The user JWT section is missing, empty or incomplete.
    #[error("cannot parse user JWT from the credentials file")]
    UserJwt,
    /// The user seed section is missing, empty or incomplete.
    #[error("cannot parse user seed from the credentials file")]
    UserSeed,
}

impl<'a> UserCredentials<'a> {
    /// Parse the labeled user JWT and seed sections, in either order.
    ///
    /// LF and CRLF line endings, surrounding line whitespace and arbitrary
    /// explanatory text outside the sections are accepted. Each section contains
    /// exactly one nonempty line. An end marker may end at EOF. JWT verification
    /// belongs to the server; seed validation belongs to the selected signer.
    pub fn parse(contents: &'a str) -> Result<Self, CredentialsError> {
        let jwt = Self::section(
            contents,
            "-----BEGIN NATS USER JWT-----",
            "------END NATS USER JWT------",
        )
        .ok_or(CredentialsError::UserJwt)?;
        let seed = Self::section(
            contents,
            "-----BEGIN USER NKEY SEED-----",
            "------END USER NKEY SEED------",
        )
        .ok_or(CredentialsError::UserSeed)?;
        Ok(Self { jwt, seed })
    }

    fn section(contents: &'a str, begin: &str, end: &str) -> Option<&'a str> {
        let mut lines = contents.lines();
        loop {
            if lines.next()?.trim() == begin {
                break;
            }
        }
        let value = lines.next()?.trim();
        if value.is_empty() || lines.next()?.trim() != end {
            return None;
        }
        Some(value)
    }

    /// The JWT to send to the server, without armor or surrounding whitespace.
    pub fn jwt(&self) -> &'a str {
        self.jwt
    }

    /// The encoded user seed to decode locally; never send it to the server.
    pub fn seed(&self) -> &'a str {
        self.seed
    }
}

/// Loads a credentials document with Tokio's non-blocking filesystem API.
#[cfg(feature = "nkeys")]
pub(crate) async fn load_creds(path: &Path) -> io::Result<String> {
    tokio::fs::read_to_string(path).await.map_err(|err| {
        io::Error::other(format!("loading creds file '{}': {}", path.display(), err))
    })
}

#[cfg(feature = "nkeys")]
pub(crate) fn parse_jwt_and_key_from_creds(contents: &str) -> io::Result<(&str, KeyPair)> {
    let credentials = UserCredentials::parse(contents)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let key = KeyPair::from_seed(credentials.seed())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok((credentials.jwt(), key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str =
        "-----BEGIN NATS USER JWT-----\nuser.jwt.signature\n------END NATS USER JWT------";
    const SEED: &str = "-----BEGIN USER NKEY SEED-----\nSUASEED\n------END USER NKEY SEED------";

    #[test]
    fn borrowed_credentials_preserve_sections_and_order_independence() {
        for text in [
            format!("{JWT}\n{SEED}"),
            format!("{SEED}\n{JWT}"),
            format!(
                "decoration\r\n{}\r\n{}",
                JWT.replace('\n', "\r\n"),
                SEED.replace('\n', "\r\n")
            ),
        ] {
            let credentials = UserCredentials::parse(&text).unwrap();
            assert_eq!(credentials.jwt(), "user.jwt.signature");
            assert_eq!(credentials.seed(), "SUASEED");
            assert!(text
                .as_bytes()
                .as_ptr_range()
                .contains(&credentials.jwt().as_ptr()));
            assert!(text
                .as_bytes()
                .as_ptr_range()
                .contains(&credentials.seed().as_ptr()));
            assert_eq!(format!("{credentials:?}"), "UserCredentials { .. }");
        }
    }

    #[test]
    fn borrowed_credentials_parse_without_allocating() {
        let text = format!("{JWT}\n{SEED}");
        let info = allocation_counter::measure(|| {
            let credentials = UserCredentials::parse(&text).unwrap();
            assert_eq!(credentials.jwt(), "user.jwt.signature");
            assert_eq!(credentials.seed(), "SUASEED");
        });
        assert_eq!(info.count_total, 0);
    }

    #[test]
    fn credentials_keep_unicode_trimming_without_a_final_newline() {
        let text = format!("{JWT}\n{SEED}");
        let text = text
            .lines()
            .map(|line| format!("\u{2003}{line}\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let credentials = UserCredentials::parse(&text).unwrap();
        assert_eq!(credentials.jwt(), "user.jwt.signature");
        assert_eq!(credentials.seed(), "SUASEED");
    }

    #[test]
    fn credentials_refuse_missing_or_incomplete_sections_without_values() {
        for text in [
            "",
            JWT,
            "-----BEGIN NATS USER JWT-----\nsecret",
            "-----BEGIN NATS USER JWT-----\n\n------END NATS USER JWT------",
        ] {
            let error = UserCredentials::parse(text).unwrap_err();
            assert!(!error.to_string().contains("secret"));
        }
    }
}
