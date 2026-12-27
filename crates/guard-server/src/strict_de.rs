use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Debug)]
enum PathSeg {
    Key(String),
    Index(usize),
}

fn format_path(segs: &[PathSeg]) -> String {
    let mut out = String::new();
    for seg in segs {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSeg::Index(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    if out.is_empty() {
        "<root>".to_string()
    } else {
        out
    }
}

struct TrackingDeserializer<'a, D> {
    inner: D,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'a, D> TrackingDeserializer<'a, D> {
    fn new(inner: D, path: &'a mut Vec<PathSeg>, unknown: &'a mut BTreeSet<String>) -> Self {
        Self {
            inner,
            path,
            unknown,
        }
    }

    fn record_unknown(&mut self) {
        self.unknown.insert(format_path(self.path));
    }
}

macro_rules! forward_to_inner_with_visitor {
    ($($method:ident ( $($arg:ident : $ty:ty),* )),* $(,)?) => {
        $(
            fn $method<V>(self, $($arg : $ty,)* visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                let tv = TrackingVisitor {
                    inner: visitor,
                    path: self.path,
                    unknown: self.unknown,
                };
                self.inner.$method($($arg,)* tv)
            }
        )*
    };
}

impl<'de, 'a, D> Deserializer<'de> for TrackingDeserializer<'a, D>
where
    D: Deserializer<'de>,
{
    type Error = D::Error;

    forward_to_inner_with_visitor! {
        deserialize_any(),
        deserialize_bool(),
        deserialize_i8(),
        deserialize_i16(),
        deserialize_i32(),
        deserialize_i64(),
        deserialize_i128(),
        deserialize_u8(),
        deserialize_u16(),
        deserialize_u32(),
        deserialize_u64(),
        deserialize_u128(),
        deserialize_f32(),
        deserialize_f64(),
        deserialize_char(),
        deserialize_str(),
        deserialize_string(),
        deserialize_bytes(),
        deserialize_byte_buf(),
        deserialize_option(),
        deserialize_unit(),
        deserialize_unit_struct(name: &'static str),
        deserialize_newtype_struct(name: &'static str),
        deserialize_seq(),
        deserialize_tuple(len: usize),
        deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_map(),
        deserialize_struct(name: &'static str, fields: &'static [&'static str]),
        deserialize_enum(name: &'static str, variants: &'static [&'static str]),
        deserialize_identifier(),
    }

    fn deserialize_ignored_any<V>(mut self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.record_unknown();
        self.inner.deserialize_ignored_any(visitor)
    }
}

struct TrackingVisitor<'a, V> {
    inner: V,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

macro_rules! forward_visit {
    ($($method:ident ( $ty:ty )),* $(,)?) => {
        $(
            fn $method<E>(self, v: $ty) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.inner.$method(v)
            }
        )*
    };
}

impl<'de, 'a, V> Visitor<'de> for TrackingVisitor<'a, V>
where
    V: Visitor<'de>,
{
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        self.inner.expecting(formatter)
    }

    forward_visit! {
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
        visit_char(char),
        visit_str(&str),
        visit_borrowed_str(&'de str),
        visit_string(String),
        visit_bytes(&[u8]),
        visit_borrowed_bytes(&'de [u8]),
        visit_byte_buf(Vec<u8>),
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.inner.visit_none()
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.inner.visit_unit()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner
            .visit_some(TrackingDeserializer::new(deserializer, self.path, self.unknown))
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.visit_newtype_struct(TrackingDeserializer::new(
            deserializer,
            self.path,
            self.unknown,
        ))
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.inner.visit_seq(TrackingSeqAccess {
            inner: seq,
            index: 0,
            path: self.path,
            unknown: self.unknown,
        })
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.inner.visit_map(TrackingMapAccess {
            inner: map,
            pending_key: None,
            path: self.path,
            unknown: self.unknown,
        })
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        self.inner.visit_enum(TrackingEnumAccess {
            inner: data,
            path: self.path,
            unknown: self.unknown,
        })
    }
}

struct TrackingSeqAccess<'a, A> {
    inner: A,
    index: usize,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'de, 'a, A> SeqAccess<'de> for TrackingSeqAccess<'a, A>
where
    A: SeqAccess<'de>,
{
    type Error = A::Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        let idx = self.index;
        self.path.push(PathSeg::Index(idx));
        let res = self.inner.next_element_seed(TrackingSeed {
            inner: seed,
            path: self.path,
            unknown: self.unknown,
        });
        self.path.pop();
        if matches!(&res, Ok(Some(_))) {
            self.index += 1;
        }
        res
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct TrackingMapAccess<'a, A> {
    inner: A,
    pending_key: Option<String>,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'de, 'a, A> MapAccess<'de> for TrackingMapAccess<'a, A>
where
    A: MapAccess<'de>,
{
    type Error = A::Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        let mut captured: Option<String> = None;
        let res = self.inner.next_key_seed(KeyCaptureSeed {
            inner: seed,
            captured: &mut captured,
        });
        self.pending_key = captured;
        res
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let pushed = self.pending_key.take();
        if let Some(k) = pushed {
            self.path.push(PathSeg::Key(k));
            let res = self.inner.next_value_seed(TrackingSeed {
                inner: seed,
                path: self.path,
                unknown: self.unknown,
            });
            self.path.pop();
            res
        } else {
            self.inner.next_value_seed(TrackingSeed {
                inner: seed,
                path: self.path,
                unknown: self.unknown,
            })
        }
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct TrackingSeed<'a, S> {
    inner: S,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'de, 'a, S> DeserializeSeed<'de> for TrackingSeed<'a, S>
where
    S: DeserializeSeed<'de>,
{
    type Value = S::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.deserialize(TrackingDeserializer::new(
            deserializer,
            self.path,
            self.unknown,
        ))
    }
}

struct KeyCaptureSeed<'a, S> {
    inner: S,
    captured: &'a mut Option<String>,
}

impl<'de, 'a, S> DeserializeSeed<'de> for KeyCaptureSeed<'a, S>
where
    S: DeserializeSeed<'de>,
{
    type Value = S::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.deserialize(KeyCaptureDeserializer {
            inner: deserializer,
            captured: self.captured,
        })
    }
}

struct KeyCaptureDeserializer<'a, D> {
    inner: D,
    captured: &'a mut Option<String>,
}

macro_rules! forward_key_de {
    ($($method:ident ( $($arg:ident : $ty:ty),* )),* $(,)?) => {
        $(
            fn $method<V>(self, $($arg : $ty,)* visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                let tv = KeyCaptureVisitor {
                    inner: visitor,
                    captured: self.captured,
                };
                self.inner.$method($($arg,)* tv)
            }
        )*
    };
}

impl<'de, 'a, D> Deserializer<'de> for KeyCaptureDeserializer<'a, D>
where
    D: Deserializer<'de>,
{
    type Error = D::Error;

    forward_key_de! {
        deserialize_any(),
        deserialize_bool(),
        deserialize_i8(),
        deserialize_i16(),
        deserialize_i32(),
        deserialize_i64(),
        deserialize_i128(),
        deserialize_u8(),
        deserialize_u16(),
        deserialize_u32(),
        deserialize_u64(),
        deserialize_u128(),
        deserialize_f32(),
        deserialize_f64(),
        deserialize_char(),
        deserialize_str(),
        deserialize_string(),
        deserialize_bytes(),
        deserialize_byte_buf(),
        deserialize_option(),
        deserialize_unit(),
        deserialize_unit_struct(name: &'static str),
        deserialize_newtype_struct(name: &'static str),
        deserialize_seq(),
        deserialize_tuple(len: usize),
        deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_map(),
        deserialize_struct(name: &'static str, fields: &'static [&'static str]),
        deserialize_enum(name: &'static str, variants: &'static [&'static str]),
        deserialize_identifier(),
        deserialize_ignored_any(),
    }
}

struct KeyCaptureVisitor<'a, V> {
    inner: V,
    captured: &'a mut Option<String>,
}

impl<'de, 'a, V> Visitor<'de> for KeyCaptureVisitor<'a, V>
where
    V: Visitor<'de>,
{
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        self.inner.expecting(formatter)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        *self.captured = Some(v.to_string());
        self.inner.visit_str(v)
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        *self.captured = Some(v.to_string());
        self.inner.visit_borrowed_str(v)
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        *self.captured = Some(v.clone());
        self.inner.visit_string(v)
    }

    forward_visit! {
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
        visit_char(char),
        visit_bytes(&[u8]),
        visit_borrowed_bytes(&'de [u8]),
        visit_byte_buf(Vec<u8>),
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.inner.visit_none()
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.inner.visit_unit()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.visit_some(KeyCaptureDeserializer {
            inner: deserializer,
            captured: self.captured,
        })
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.visit_newtype_struct(KeyCaptureDeserializer {
            inner: deserializer,
            captured: self.captured,
        })
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.inner.visit_seq(seq)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.inner.visit_map(map)
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        self.inner.visit_enum(data)
    }
}

struct TrackingEnumAccess<'a, A> {
    inner: A,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'de, 'a, A> EnumAccess<'de> for TrackingEnumAccess<'a, A>
where
    A: EnumAccess<'de>,
{
    type Error = A::Error;
    type Variant = TrackingVariantAccess<'a, A::Variant>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let (val, var) = self.inner.variant_seed(seed)?;
        Ok((
            val,
            TrackingVariantAccess {
                inner: var,
                path: self.path,
                unknown: self.unknown,
            },
        ))
    }
}

struct TrackingVariantAccess<'a, A> {
    inner: A,
    path: &'a mut Vec<PathSeg>,
    unknown: &'a mut BTreeSet<String>,
}

impl<'de, 'a, A> VariantAccess<'de> for TrackingVariantAccess<'a, A>
where
    A: VariantAccess<'de>,
{
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.inner.newtype_variant_seed(TrackingSeed {
            inner: seed,
            path: self.path,
            unknown: self.unknown,
        })
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.tuple_variant(
            len,
            TrackingVisitor {
                inner: visitor,
                path: self.path,
                unknown: self.unknown,
            },
        )
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.struct_variant(
            fields,
            TrackingVisitor {
                inner: visitor,
                path: self.path,
                unknown: self.unknown,
            },
        )
    }
}

/// Deserialize a TOML string into `T` while collecting dotted paths of any unknown/ignored keys.
pub fn find_unknown_toml_fields<T: DeserializeOwned>(raw: &str) -> Result<Vec<String>, String> {
    let val: toml::Value = toml::from_str(raw).map_err(|e| e.to_string())?;
    let mut path = Vec::new();
    let mut unknown = BTreeSet::new();
    T::deserialize(TrackingDeserializer::new(val, &mut path, &mut unknown))
        .map_err(|e| e.to_string())?;
    Ok(unknown.into_iter().collect())
}

/// Deserialize a JSON string into `T` while collecting dotted paths of any unknown/ignored keys.
pub fn find_unknown_json_fields<T: DeserializeOwned>(raw: &str) -> Result<Vec<String>, String> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let mut path = Vec::new();
    let mut unknown = BTreeSet::new();
    T::deserialize(TrackingDeserializer::new(val, &mut path, &mut unknown))
        .map_err(|e| e.to_string())?;
    Ok(unknown.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundled_assets::{DEFAULT_CONFIG_TOML, DEFAULT_POLICY_JSON, DEFAULT_RULES_TOML};
    use crate::config::ServerConfig;
    use guard_policy::{DnsProxyConfig, PolicyDocument, RulesDocument};

    #[test]
    fn bundled_defaults_have_zero_unknown_fields() {
        let u_cfg = find_unknown_toml_fields::<ServerConfig>(DEFAULT_CONFIG_TOML)
            .expect("parse DEFAULT_CONFIG_TOML");
        assert!(u_cfg.is_empty(), "unexpected unknown fields in DEFAULT_CONFIG_TOML: {:?}", u_cfg);

        let u_pol = find_unknown_json_fields::<PolicyDocument>(DEFAULT_POLICY_JSON)
            .expect("parse DEFAULT_POLICY_JSON");
        assert!(u_pol.is_empty(), "unexpected unknown fields in DEFAULT_POLICY_JSON: {:?}", u_pol);

        let u_rules = find_unknown_toml_fields::<RulesDocument>(DEFAULT_RULES_TOML)
            .expect("parse DEFAULT_RULES_TOML");
        assert!(u_rules.is_empty(), "unexpected unknown fields in DEFAULT_RULES_TOML: {:?}", u_rules);

        let dns_json = serde_json::to_string_pretty(&DnsProxyConfig::default()).unwrap();
        let u_dns = find_unknown_json_fields::<DnsProxyConfig>(&dns_json)
            .expect("parse default DnsProxyConfig");
        assert!(u_dns.is_empty(), "unexpected unknown fields in DnsProxyConfig: {:?}", u_dns);
    }

    #[test]
    fn detects_misspelled_keys_with_exact_paths() {
        let bad_toml = r#"
schema_version = 1
[server]
htp_bind = "127.0.0.1:8443"
"#;
        let u = find_unknown_toml_fields::<ServerConfig>(bad_toml).expect("parse bad config");
        assert_eq!(u, vec!["server.htp_bind"]);

        let mut pol: serde_json::Value = serde_json::from_str(DEFAULT_POLICY_JSON).unwrap();
        pol["profiles"][0]["weekday_minuts"] = serde_json::json!(45);
        pol["profiles"][0]["machine_overrides"] = serde_json::json!({
            "KIDS-PC-01": {
                "trust_mode": true,
                "dns_service_overrides": { "youtube": false },
                "bad_override_key": 123
            }
        });
        let u_pol = find_unknown_json_fields::<PolicyDocument>(&pol.to_string())
            .expect("parse policy with typos");
        assert!(
            u_pol.contains(&"profiles[0].weekday_minuts".to_string()),
            "missing weekday_minuts in {:?}",
            u_pol
        );
        assert!(
            u_pol.contains(&"profiles[0].machine_overrides.KIDS-PC-01.bad_override_key".to_string()),
            "missing bad_override_key in {:?}",
            u_pol
        );
        assert!(
            !u_pol.iter().any(|p| p.contains("youtube")),
            "dynamic dns_service_overrides key must not be flagged: {:?}",
            u_pol
        );

        let bad_rules = format!("{}\nseverty = \"High\"\n", DEFAULT_RULES_TOML.trim_end());
        let u_rules = find_unknown_toml_fields::<RulesDocument>(&bad_rules).expect("parse bad rules");
        assert!(
            u_rules.iter().any(|p| p.ends_with("severty")),
            "expected severty unknown field, got {:?}",
            u_rules
        );

        let bad_dns = serde_json::json!({
            "enabled": true,
            "listen_addr": "127.0.0.1:53",
            "upstrem_url": "https://family.adguard-dns.com/dns-query"
        })
        .to_string();
        let u_dns = find_unknown_json_fields::<DnsProxyConfig>(&bad_dns).expect("parse bad dns");
        assert_eq!(u_dns, vec!["upstrem_url"]);
    }

    #[test]
    fn allows_dynamic_maps_aliases_and_null_optional_fields() {
        let mut pol: serde_json::Value = serde_json::from_str(DEFAULT_POLICY_JSON).unwrap();
        pol["profiles"][0]["machine_overrides"] = serde_json::json!({
            "LIVING-ROOM-PC": {
                "trust_mode": true,
                "weekday_budget_minutes": null,
                "dns_service_overrides": { "tiktok": true, "roblox": false }
            }
        });
        pol["profiles"][0]["bound_accounts"] = serde_json::json!([
            {
                "machine_id": "LIVING-ROOM-PC",
                "os_user_id": "S-1-5-21-1-2-3-1001",
                "username": "alex"
            }
        ]);
        let u_pol = find_unknown_json_fields::<PolicyDocument>(&pol.to_string())
            .expect("parse valid policy with aliases and dynamic maps");
        assert!(u_pol.is_empty(), "unexpected unknown fields: {:?}", u_pol);
    }
}
