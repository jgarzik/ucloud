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

/// Metadata about a `ucloud-etcd` Raft cluster member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtcdMemberInfo {
    pub id: String,
    pub name: String,
    pub peer_urls: Vec<String>,
    pub is_learner: bool,
}

/// Abstract key-value persistence layer for Cluster 0 state.
///
/// Production runs `EtcdStore` backed by the dedicated `ucloud-etcd` systemd
/// service over mTLS; integration tests use `MemoryStore`.
#[async_trait]
pub trait StateStore: Send + Sync {
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, CtlError>;
    async fn get_bytes_with_rev(
        &self,
        key: &str,
    ) -> Result<Option<(Vec<u8>, i64)>, CtlError>;
    async fn put_bytes(
        &self,
        key: &str,
        value: Vec<u8>,
    ) -> Result<(), CtlError>;
    /// Atomic compare-and-swap via etcd `/v3/kv/txn`:
    /// - `expected_mod_rev == 0`: succeeds ONLY if `key` does not exist
    ///   (`create_revision == 0`).
    /// - `expected_mod_rev > 0`: succeeds ONLY if `key`'s `mod_revision`
    ///   matches `expected_mod_rev`.
    async fn compare_and_put(
        &self,
        key: &str,
        expected_mod_rev: i64,
        value: Vec<u8>,
    ) -> Result<bool, CtlError>;
    /// Atomically deletes `key` ONLY if its current `mod_revision` equals
    /// `expected_mod_rev` (prevents deleting a newly created replacement key).
    async fn compare_and_delete(
        &self,
        key: &str,
        expected_mod_rev: i64,
    ) -> Result<bool, CtlError>;
    async fn delete(&self, key: &str) -> Result<(), CtlError>;
    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CtlError>;

    async fn etcd_list_members(
        &self,
    ) -> Result<Vec<EtcdMemberInfo>, CtlError> {
        Ok(Vec::new())
    }

    async fn etcd_add_member(
        &self,
        _peer_url: &str,
        _is_learner: bool,
    ) -> Result<String, CtlError> {
        Ok(String::new())
    }

    async fn etcd_remove_member(
        &self,
        _member_id: &str,
    ) -> Result<(), CtlError> {
        Ok(())
    }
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

pub async fn get_json_with_rev<T: DeserializeOwned>(
    store: &dyn StateStore,
    key: &str,
) -> Result<Option<(T, i64)>, CtlError> {
    let Some((bytes, rev)) = store.get_bytes_with_rev(key).await? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)
        .map_err(|e| CtlError::Storage(e.to_string()))?;
    Ok(Some((value, rev)))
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

pub async fn compare_and_put_json<T: Serialize + Sync>(
    store: &dyn StateStore,
    key: &str,
    expected_mod_rev: i64,
    value: &T,
) -> Result<bool, CtlError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| CtlError::Storage(e.to_string()))?;
    store.compare_and_put(key, expected_mod_rev, bytes).await
}

pub async fn create_json_if_absent<T: Serialize + Sync>(
    store: &dyn StateStore,
    key: &str,
    value: &T,
) -> Result<bool, CtlError> {
    compare_and_put_json(store, key, 0, value).await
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
    #[serde(default)]
    mod_revision: serde_json::Value,
}

impl EtcdKv {
    fn mod_rev_i64(&self) -> i64 {
        match &self.mod_revision {
            serde_json::Value::String(s) => s.parse().unwrap_or(0),
            serde_json::Value::Number(n) => n.as_i64().unwrap_or(0),
            _ => 0,
        }
    }
}

#[derive(Deserialize)]
struct EtcdTxnResp {
    #[serde(default)]
    succeeded: bool,
}

#[derive(Deserialize)]
struct EtcdMemberListResp {
    #[serde(default)]
    members: Vec<EtcdMemberRaw>,
}

#[derive(Deserialize)]
struct EtcdMemberAddResp {
    #[serde(default)]
    member: Option<EtcdMemberRaw>,
}

#[derive(Deserialize)]
struct EtcdMemberRaw {
    #[serde(default, rename = "ID")]
    id: serde_json::Value,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "peerURLs")]
    peer_urls: Vec<String>,
    #[serde(default, rename = "isLearner")]
    is_learner: bool,
}

impl EtcdMemberRaw {
    fn id_string(&self) -> String {
        match &self.id {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }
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

    #[cfg(test)]
    fn connect_plaintext(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            client: reqwest::Client::new(),
        }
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
        Ok(self.get_bytes_with_rev(key).await?.map(|(b, _)| b))
    }

    async fn get_bytes_with_rev(
        &self,
        key: &str,
    ) -> Result<Option<(Vec<u8>, i64)>, CtlError> {
        let resp: EtcdRangeResp = self
            .post_etcd("/v3/kv/range", &json!({ "key": B64.encode(key) }))
            .await?;
        let Some(kv) = resp.kvs.into_iter().next() else {
            return Ok(None);
        };
        let rev = kv.mod_rev_i64();
        let bytes = B64
            .decode(kv.value)
            .map_err(|e| CtlError::Storage(e.to_string()))?;
        Ok(Some((bytes, rev)))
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

    async fn compare_and_put(
        &self,
        key: &str,
        expected_mod_rev: i64,
        value: Vec<u8>,
    ) -> Result<bool, CtlError> {
        let key_b64 = B64.encode(key);
        let val_b64 = B64.encode(value);
        let compare = if expected_mod_rev == 0 {
            json!({
                "key": key_b64,
                "result": "EQUAL",
                "target": "CREATE",
                "create_revision": "0",
            })
        } else {
            json!({
                "key": key_b64,
                "result": "EQUAL",
                "target": "MOD",
                "mod_revision": expected_mod_rev.to_string(),
            })
        };
        let body = json!({
            "compare": [compare],
            "success": [{
                "request_put": {
                    "key": key_b64,
                    "value": val_b64,
                }
            }],
        });
        let resp: EtcdTxnResp = self.post_etcd("/v3/kv/txn", &body).await?;
        Ok(resp.succeeded)
    }

    async fn compare_and_delete(
        &self,
        key: &str,
        expected_mod_rev: i64,
    ) -> Result<bool, CtlError> {
        let key_b64 = B64.encode(key);
        let body = json!({
            "compare": [{
                "key": key_b64,
                "result": "EQUAL",
                "target": "MOD",
                "mod_revision": expected_mod_rev.to_string(),
            }],
            "success": [{
                "request_delete_range": {
                    "key": key_b64,
                }
            }],
        });
        let resp: EtcdTxnResp = self.post_etcd("/v3/kv/txn", &body).await?;
        Ok(resp.succeeded)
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

    async fn etcd_list_members(
        &self,
    ) -> Result<Vec<EtcdMemberInfo>, CtlError> {
        let resp: EtcdMemberListResp = self
            .post_etcd("/v3/cluster/member/list", &json!({}))
            .await?;
        Ok(resp
            .members
            .into_iter()
            .map(|m| EtcdMemberInfo {
                id: m.id_string(),
                name: m.name,
                peer_urls: m.peer_urls,
                is_learner: m.is_learner,
            })
            .collect())
    }

    async fn etcd_add_member(
        &self,
        peer_url: &str,
        is_learner: bool,
    ) -> Result<String, CtlError> {
        let existing = self.etcd_list_members().await?;
        if let Some(m) = existing
            .iter()
            .find(|m| m.peer_urls.iter().any(|u| u == peer_url))
        {
            return Ok(m.id.clone());
        }
        let resp: EtcdMemberAddResp = self
            .post_etcd(
                "/v3/cluster/member/add",
                &json!({
                    "peerURLs": [peer_url],
                    "isLearner": is_learner,
                }),
            )
            .await?;
        Ok(resp.member.map(|m| m.id_string()).unwrap_or_default())
    }

    async fn etcd_remove_member(
        &self,
        member_id: &str,
    ) -> Result<(), CtlError> {
        if member_id.is_empty() {
            return Ok(());
        }
        let _: serde_json::Value = self
            .post_etcd(
                "/v3/cluster/member/remove",
                &json!({ "ID": member_id }),
            )
            .await?;
        Ok(())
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

#[derive(Default)]
struct MemoryState {
    rev: i64,
    kvs: BTreeMap<String, (Vec<u8>, i64)>,
    members: Vec<EtcdMemberInfo>,
    next_member_id: u64,
}

/// In-memory store for fast, deterministic in-process tests.
#[derive(Default, Clone)]
pub struct MemoryStore {
    inner: Arc<RwLock<MemoryState>>,
}

#[async_trait]
impl StateStore for MemoryStore {
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, CtlError> {
        Ok(self.inner.read().await.kvs.get(key).map(|(v, _)| v.clone()))
    }

    async fn get_bytes_with_rev(
        &self,
        key: &str,
    ) -> Result<Option<(Vec<u8>, i64)>, CtlError> {
        Ok(self.inner.read().await.kvs.get(key).cloned())
    }

    async fn put_bytes(
        &self,
        key: &str,
        value: Vec<u8>,
    ) -> Result<(), CtlError> {
        let mut st = self.inner.write().await;
        st.rev += 1;
        let rev = st.rev;
        st.kvs.insert(key.to_string(), (value, rev));
        Ok(())
    }

    async fn compare_and_put(
        &self,
        key: &str,
        expected_mod_rev: i64,
        value: Vec<u8>,
    ) -> Result<bool, CtlError> {
        let mut st = self.inner.write().await;
        let matches = match st.kvs.get(key) {
            None => expected_mod_rev == 0,
            Some((_, cur_rev)) => *cur_rev == expected_mod_rev,
        };
        if !matches {
            return Ok(false);
        }
        st.rev += 1;
        let rev = st.rev;
        st.kvs.insert(key.to_string(), (value, rev));
        Ok(true)
    }

    async fn compare_and_delete(
        &self,
        key: &str,
        expected_mod_rev: i64,
    ) -> Result<bool, CtlError> {
        let mut st = self.inner.write().await;
        let matches = st
            .kvs
            .get(key)
            .is_some_and(|(_, cur_rev)| *cur_rev == expected_mod_rev);
        if !matches {
            return Ok(false);
        }
        st.kvs.remove(key);
        Ok(true)
    }

    async fn delete(&self, key: &str) -> Result<(), CtlError> {
        self.inner.write().await.kvs.remove(key);
        Ok(())
    }

    async fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CtlError> {
        let guard = self.inner.read().await;
        Ok(guard
            .kvs
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect())
    }

    async fn etcd_list_members(
        &self,
    ) -> Result<Vec<EtcdMemberInfo>, CtlError> {
        Ok(self.inner.read().await.members.clone())
    }

    async fn etcd_add_member(
        &self,
        peer_url: &str,
        is_learner: bool,
    ) -> Result<String, CtlError> {
        let mut st = self.inner.write().await;
        if let Some(m) = st
            .members
            .iter()
            .find(|m| m.peer_urls.iter().any(|u| u == peer_url))
        {
            return Ok(m.id.clone());
        }
        st.next_member_id += 1;
        let id = st.next_member_id.to_string();
        st.members.push(EtcdMemberInfo {
            id: id.clone(),
            name: String::new(),
            peer_urls: vec![peer_url.to_string()],
            is_learner,
        });
        Ok(id)
    }

    async fn etcd_remove_member(
        &self,
        member_id: &str,
    ) -> Result<(), CtlError> {
        self.inner
            .write()
            .await
            .members
            .retain(|m| m.id != member_id);
        Ok(())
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

    #[tokio::test]
    async fn memory_store_compare_and_put_enforces_cas() {
        let store = MemoryStore::default();
        assert!(store
            .compare_and_put("/k", 0, b"v1".to_vec())
            .await
            .unwrap());
        assert!(!store
            .compare_and_put("/k", 0, b"v2".to_vec())
            .await
            .unwrap());
        let (val, rev) =
            store.get_bytes_with_rev("/k").await.unwrap().unwrap();
        assert_eq!(val, b"v1");
        assert!(store
            .compare_and_put("/k", rev, b"v2".to_vec())
            .await
            .unwrap());
        assert!(!store
            .compare_and_put("/k", rev, b"v3".to_vec())
            .await
            .unwrap());
    }

    #[derive(Default)]
    struct MockEtcdState {
        rev: i64,
        kvs: BTreeMap<Vec<u8>, (Vec<u8>, i64)>,
        members: Vec<serde_json::Value>,
        next_member_id: u64,
    }

    type SharedMockEtcd = std::sync::Arc<RwLock<MockEtcdState>>;

    async fn mock_kv_put(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let k = B64.decode(body["key"].as_str().unwrap()).unwrap();
        let v = B64.decode(body["value"].as_str().unwrap()).unwrap();
        let mut g = st.write().await;
        g.rev += 1;
        let rev = g.rev;
        g.kvs.insert(k, (v, rev));
        axum::Json(json!({ "header": { "revision": rev.to_string() } }))
    }

    async fn mock_kv_range(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let k = B64.decode(body["key"].as_str().unwrap()).unwrap();
        let range_end = body
            .get("range_end")
            .and_then(|v| v.as_str())
            .map(|s| B64.decode(s).unwrap());
        let g = st.read().await;
        let kvs: Vec<serde_json::Value> = match range_end {
            Some(end) => g
                .kvs
                .iter()
                .filter(|(ek, _)| **ek >= k && **ek < end)
                .map(|(ek, (ev, rev))| {
                    json!({
                        "key": B64.encode(ek),
                        "value": B64.encode(ev),
                        "mod_revision": rev.to_string(),
                    })
                })
                .collect(),
            None => g
                .kvs
                .get(&k)
                .map(|(ev, rev)| {
                    vec![json!({
                        "key": B64.encode(&k),
                        "value": B64.encode(ev),
                        "mod_revision": rev.to_string(),
                    })]
                })
                .unwrap_or_default(),
        };
        axum::Json(json!({ "kvs": kvs }))
    }

    async fn mock_kv_delete(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let k = B64.decode(body["key"].as_str().unwrap()).unwrap();
        st.write().await.kvs.remove(&k);
        axum::Json(json!({ "deleted": "1" }))
    }

    async fn mock_kv_txn(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let cmp = &body["compare"][0];
        let k = B64.decode(cmp["key"].as_str().unwrap()).unwrap();
        let target = cmp["target"].as_str().unwrap();
        let mut g = st.write().await;
        let ok = match target {
            "CREATE" => !g.kvs.contains_key(&k),
            "MOD" => {
                let want: i64 =
                    cmp["mod_revision"].as_str().unwrap().parse().unwrap();
                g.kvs.get(&k).is_some_and(|(_, r)| *r == want)
            }
            _ => false,
        };
        if ok {
            let put = &body["success"][0]["request_put"];
            let pk = B64.decode(put["key"].as_str().unwrap()).unwrap();
            let pv = B64.decode(put["value"].as_str().unwrap()).unwrap();
            g.rev += 1;
            let rev = g.rev;
            g.kvs.insert(pk, (pv, rev));
        }
        axum::Json(json!({ "succeeded": ok }))
    }

    async fn mock_member_list(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
    ) -> axum::Json<serde_json::Value> {
        let members = st.read().await.members.clone();
        axum::Json(json!({ "members": members }))
    }

    async fn mock_member_add(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let mut g = st.write().await;
        g.next_member_id += 1;
        let m = json!({
            "ID": g.next_member_id.to_string(),
            "name": "",
            "peerURLs": body["peerURLs"],
            "isLearner": body["isLearner"],
        });
        g.members.push(m.clone());
        axum::Json(json!({ "member": m }))
    }

    async fn mock_member_remove(
        axum::extract::State(st): axum::extract::State<SharedMockEtcd>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        let id = body["ID"].as_str().unwrap_or_default();
        st.write()
            .await
            .members
            .retain(|m| m["ID"].as_str() != Some(id));
        axum::Json(json!({}))
    }

    async fn spawn_mock_etcd_gateway() -> (String, tokio::task::JoinHandle<()>)
    {
        use axum::routing::post;

        let shared: SharedMockEtcd =
            std::sync::Arc::new(RwLock::new(MockEtcdState::default()));
        let app = axum::Router::new()
            .route("/v3/kv/put", post(mock_kv_put))
            .route("/v3/kv/range", post(mock_kv_range))
            .route("/v3/kv/deleterange", post(mock_kv_delete))
            .route("/v3/kv/txn", post(mock_kv_txn))
            .route("/v3/cluster/member/list", post(mock_member_list))
            .route("/v3/cluster/member/add", post(mock_member_add))
            .route("/v3/cluster/member/remove", post(mock_member_remove))
            .with_state(shared);

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn etcd_store_http_wire_protocol_cas_prefix_and_members() {
        let (ep, server) = spawn_mock_etcd_gateway().await;
        let store = EtcdStore::connect_plaintext(ep);

        assert!(store.get_bytes("/ucloud/missing").await.unwrap().is_none());

        // Create-if-absent CAS (expected_mod_rev == 0).
        assert!(store
            .compare_and_put("/ucloud/nodes/n1", 0, b"node1".to_vec())
            .await
            .unwrap());
        assert!(!store
            .compare_and_put("/ucloud/nodes/n1", 0, b"dup".to_vec())
            .await
            .unwrap());

        let (v, rev) = store
            .get_bytes_with_rev("/ucloud/nodes/n1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v, b"node1");
        assert!(rev > 0);

        // Mod-revision CAS succeeds once and fails on stale rev.
        assert!(store
            .compare_and_put("/ucloud/nodes/n1", rev, b"node1-v2".to_vec())
            .await
            .unwrap());
        assert!(!store
            .compare_and_put("/ucloud/nodes/n1", rev, b"stale".to_vec())
            .await
            .unwrap());

        // Prefix scan returns only keys inside the prefix boundary.
        store
            .put_bytes("/ucloud/nodes/n2", b"node2".to_vec())
            .await
            .unwrap();
        store
            .put_bytes("/ucloud/other/x", b"other".to_vec())
            .await
            .unwrap();
        let listed = store.list_prefix("/ucloud/nodes/").await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed[0],
            ("/ucloud/nodes/n1".into(), b"node1-v2".to_vec())
        );
        assert_eq!(listed[1], ("/ucloud/nodes/n2".into(), b"node2".to_vec()));

        // Delete removes exact key.
        store.delete("/ucloud/nodes/n2").await.unwrap();
        assert!(store.get_bytes("/ucloud/nodes/n2").await.unwrap().is_none());

        // Cluster member add (idempotent), list, and remove.
        let id = store
            .etcd_add_member("https://10.90.0.2:2480", true)
            .await
            .unwrap();
        let id_dup = store
            .etcd_add_member("https://10.90.0.2:2480", true)
            .await
            .unwrap();
        assert_eq!(id, id_dup);
        let members = store.etcd_list_members().await.unwrap();
        assert_eq!(members.len(), 1);
        assert!(members[0].is_learner);
        store.etcd_remove_member(&id).await.unwrap();
        assert!(store.etcd_list_members().await.unwrap().is_empty());

        server.abort();
    }
}
