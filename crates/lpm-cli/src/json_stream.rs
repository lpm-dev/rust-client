use std::borrow::Cow;
use std::ops::Deref;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// JSON object key that borrows directly from the input slice whenever the key
/// contains no escapes, avoiding the unconditional allocation of serde's
/// blanket `Deserialize for Cow<'de, str>`.
pub(crate) struct BorrowedJsonKey<'de>(pub(crate) Cow<'de, str>);

impl Deref for BorrowedJsonKey<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.0.as_ref()
    }
}

impl AsRef<str> for BorrowedJsonKey<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl PartialEq<&str> for BorrowedJsonKey<'_> {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.0.as_ref() == *other
    }
}

impl<'de> Deserialize<'de> for BorrowedJsonKey<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = BorrowedJsonKey<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object key")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(BorrowedJsonKey(Cow::Borrowed(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BorrowedJsonKey(Cow::Owned(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(BorrowedJsonKey(Cow::Owned(v)))
            }
        }

        deserializer.deserialize_str(KeyVisitor)
    }
}

/// Discards an arbitrary JSON value while enforcing the same strict validation
/// as `serde_json::Value` (including UTF-16 surrogate pairing, numeric bounds,
/// and recursion depth), unlike `serde::de::IgnoredAny` which skips string
/// escape pairing checks in `serde_json`.
pub(crate) struct StrictIgnoredJson;

impl<'de> Deserialize<'de> for StrictIgnoredJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictIgnoredVisitor;

        impl<'de> Visitor<'de> for StrictIgnoredVisitor {
            type Value = StrictIgnoredJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any valid JSON value")
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_borrowed_str<E: de::Error>(self, _: &'de str) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(StrictIgnoredJson)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<BorrowedJsonKey<'de>, StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(StrictIgnoredJson)
            }
        }

        deserializer.deserialize_any(StrictIgnoredVisitor)
    }
}
