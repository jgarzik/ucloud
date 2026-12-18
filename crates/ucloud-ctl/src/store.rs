use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::RwLock;
use ucloud_api::build_mtls_client;

use crate::CtlError;

/// Abstract key-value persistence layer for Cluster 0 state.
///
/// Production runs `EtcdStore` backed by the dedicated `ucloud-etcd` systemd
/// service over mTLS; integration tests use `MemoryStore`.
#[async_trait]
pub trait StateStore: Send + Sync {
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, CtlError>;
    async fn put_bytes(
        &self,
        key: &str,
        value: Vec<u8>,
    ) -> Result<(), CtlError>;
    async fn delete(&self, key: &str) -> Result<(), CtlError>;
    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CtlError>;
}

pub async fn get_json<T: DeserializeOwned>(
    store: &dyn StateStore,
    key: &str,
) -> Result<Option<T>, CtlError> {
    let Some(bytes) = store.get_bytes(key).await? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)
        .map_err(|e| CtlError::Storage(e.to_string()))?;
    Ok(Some(value))
}

pub async fn put_json<T: Serialize + Sync>(
    store: &dyn StateStore,
    key: &str,
    value: &T,
) -> Result<(), CtlError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| CtlError::Storage(e.to_string()))?;
    store.put_bytes(key, bytes).await
}

pub async fn list_json<T: DeserializeOwned>(
    store: &dyn StateStore,
    prefix: &str,
) -> Result<Vec<T>, CtlError> {
    let raw = store.list_prefix(prefix).await?;
    let mut items = Vec::with_capacity(raw.len());
    for (_, bytes) in raw {
        let item = serde_json::from_slice(&bytes)
            .map_err(|e| CtlError::Storage(e.to_string()))?;
        items.push(item);
    }
    Ok(items)
}

#[derive(Deserialize)]
struct EtcdRangeResp {
    #[serde(default)]
    kvs: Vec<EtcdKv>,
}

#[derive(Deserialize)]
struct EtcdKv {
    key: String,
    #[serde(default)]
    value: String,
}

/// Dedicated `ucloud-etcd` v3 store using etcd's native HTTP/JSON gRPC-Gateway
/// (`/v3/kv/*`) over strict mTLS with `aws-lc-rs`.
pub struct EtcdStore {
    endpoint: String,
    client: reqwest::Client,
}

impl EtcdStore {
    pub fn connect_mtls(
        endpoint: impl Into<String>,
        ca_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, CtlError> {
        let client =
            build_mtls_client(ca_pem, client_cert_pem, client_key_pem)
                .map_err(|e| CtlError::Storage(e.to_string()))?;
        Ok(Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            client,
        })
    }

    async fn post_etcd<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, CtlError> {
        let url = format!("{}{path}", self.endpoint);
        let resp = self
            .client
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|e| CtlError::Storage(format!("etcd {path}: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CtlError::Storage(format!(
                "etcd {path} returned {status}: {text}"
            )));
        }
        resp.json::<T>()
            .await
            .map_err(|e| CtlError::Storage(e.to_string()))
    }
}

#[async_trait]
impl StateStore for EtcdStore {
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, CtlError> {
        let resp: EtcdRangeResp = self
            .post_etcd("/v3/kv/range", &json!({ "key": B64.encode(key) }))
            .await?;
        let Some(kv) = resp.kvs.into_iter().next() else {
            return Ok(None);
        };
        let bytes = B64
            .decode(kv.value)
            .map_err(|e| CtlError::Storage(e.to_string()))?;
        Ok(Some(bytes))
    }

    async fn put_bytes(
        &self,
        key: &str,
        value: Vec<u8>,
    ) -> Result<(), CtlError> {
        let _: serde_json::Value = self
            .post_etcd(
                "/v3/kv/put",
                &json!({
                    "key": B64.encode(key),
                    "value": B64.encode(value),
                }),
            )
            .await?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), CtlError> {
        let _: serde_json::Value = self
            .post_etcd(
                "/v3/kv/deleterange",
                &json!({ "key": B64.encode(key) }),
            )
            .await?;
        Ok(())
    }

    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CtlError> {
        let range_end = prefix_range_end(prefix.as_bytes());
        let resp: EtcdRangeResp = self
            .post_etcd(
                "/v3/kv/range",
                &json!({
                    "key": B64.encode(prefix),
                    "range_end": B64.encode(range_end),
                }),
            )
            .await?;
        let mut out = Vec::with_capacity(resp.kvs.len());
        for kv in resp.kvs {
            let key_bytes = B64
                .decode(kv.key)
                .map_err(|e| CtlError::Storage(e.to_string()))?;
            let key = String::from_utf8(key_bytes)
                .map_err(|e| CtlError::Storage(e.to_string()))?;
            let val = B64
                .decode(kv.value)
                .map_err(|e| CtlError::Storage(e.to_string()))?;
            out.push((key, val));
        }
        Ok(out)
    }
}

/// Computes etcd's exclusive `range_end` for a prefix scan (`getPrefixRangeEnd`).
pub fn prefix_range_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    for i in (0..end.len()).rev() {
        if end[i] < 0xff {
            end[i] += 1;
            end.truncate(i + 1);
            return end;
        }
    }
    vec![0]
}

/// In-memory store for fast, deterministic in-process tests.
#[derive(Default, Clone)]
pub struct MemoryStore {
    inner: Arc<RwLock<BTreeMap<String, Vec<u8>>>>,
}

#[async_trait]
impl StateStore for MemoryStore {
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, CtlError> {
        Ok(self.inner.read().await.get(key).cloned())
    }

    async fn put_bytes(
        &self,
        key: &str,
        value: Vec<u8>,
    ) -> Result<(), CtlError> {
        self.inner.write().await.insert(key.to_string(), value);
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), CtlError> {
        self.inner.write().await.remove(key);
        Ok(())
    }

    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CtlError> {
        let guard = self.inner.read().await;
        Ok(guard
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_etcd_prefix_range_end() {
        assert_eq!(prefix_range_end(b"/ucloud/nodes/"), b"/ucloud/nodes0");
        assert_eq!(prefix_range_end(b"abc"), b"abd");
        assert_eq!(prefix_range_end(&[0xff, 0xff]), vec![0]);
    }
}
