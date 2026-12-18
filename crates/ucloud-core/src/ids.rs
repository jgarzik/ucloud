use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::CoreError;

macro_rules! define_typed_id {
    ($name:ident, $prefix:literal) => {
        #[derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            Hash,
            PartialOrd,
            Ord,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new() -> Self {
                Self(format!("{}_{}", $prefix, Uuid::now_v7()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn parse(raw: &str) -> Result<Self, CoreError> {
                let expected = concat!($prefix, "_");
                let Some(rest) = raw.strip_prefix(expected) else {
                    return Err(CoreError::InvalidId {
                        value: raw.to_string(),
                        reason: format!("expected prefix `{expected}`"),
                    });
                };
                Uuid::parse_str(rest).map_err(|err| CoreError::InvalidId {
                    value: raw.to_string(),
                    reason: err.to_string(),
                })?;
                Ok(Self(raw.to_string()))
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = CoreError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }
    };
}

define_typed_id!(OrgId, "org");
define_typed_id!(NetworkId, "net");
define_typed_id!(ClusterId, "clu");
define_typed_id!(NodeId, "node");
define_typed_id!(PrincipalId, "prin");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_ids_roundtrip_and_reject_bad_prefix() {
        let org = OrgId::new();
        assert!(org.as_str().starts_with("org_"));
        assert_eq!(OrgId::parse(org.as_str()).unwrap(), org);

        let err = NodeId::parse(org.as_str()).unwrap_err();
        assert!(err.to_string().contains("expected prefix `node_`"));
    }
}
