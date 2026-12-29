// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! JSON-RPC client for xmrig_proxy.

use serde::de::DeserializeOwned;
use serde::Serialize;
use tracing::{debug, trace};

use crate::types::{
    GetBlockTemplateParams, GetBlockTemplateResponse, JsonRpcError, JsonRpcRequest,
    SubmitBlockResponse,
};

/// Error type for HTTP client operations
#[derive(Debug)]
pub enum HttpClientError {
    ClientBuild(reqwest::Error),
    Request(reqwest::Error),
    Response(serde_json::Error),
    /// Non-2xx HTTP status; the body is kept to aid diagnosing proxy-side failures.
    HttpStatus {
        status: u16,
        body: String,
    },
    /// JSON-RPC 2.0 `error` member from the proxy.
    RpcError(JsonRpcError),
    /// 2xx response with neither an `error` nor a `result` member.
    MissingResult,
}

impl std::fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpClientError::ClientBuild(e) => write!(f, "client build error: {}", e),
            HttpClientError::Request(e) => write!(f, "request failed: {}", e),
            HttpClientError::Response(e) => write!(f, "invalid JSON in response: {}", e),
            HttpClientError::HttpStatus { status, body } => {
                write!(f, "proxy returned HTTP {}: {}", status, body)
            }
            HttpClientError::RpcError(e) => {
                write!(f, "RPC error {}: {}", e.code, e.message)
            }
            HttpClientError::MissingResult => {
                write!(f, "response had no result (and no RPC error)")
            }
        }
    }
}

impl std::error::Error for HttpClientError {}

impl From<reqwest::Error> for HttpClientError {
    fn from(err: reqwest::Error) -> Self {
        HttpClientError::Request(err)
    }
}

pub struct HttpClient {
    client: reqwest::Client,
    url: String,
}

impl HttpClient {
    pub fn new(url: &str) -> Result<Self, HttpClientError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(HttpClientError::ClientBuild)?;
        Ok(Self {
            client,
            url: url.to_string(),
        })
    }

    /// POST a JSON-RPC envelope and decode the `result` member.
    ///
    /// The response is checked in order: HTTP status, then the JSON-RPC
    /// `error` member, then `result`. A proxy error therefore surfaces as
    /// `RpcError` with the proxy's message instead of a bare `MissingResult`
    /// (or, worse, a silently empty success).
    async fn post_rpc<R: DeserializeOwned>(
        &self,
        body: serde_json::Value,
    ) -> Result<R, HttpClientError> {
        let response = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(HttpClientError::Request)?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(HttpClientError::HttpStatus { status, body });
        }

        let response_value: serde_json::Value = response.json().await.map_err(|e| {
            HttpClientError::Response(serde_json::Error::io(std::io::Error::other(e)))
        })?;

        trace!("JSON-RPC response: {}", response_value);

        if let Some(error) = response_value.get("error") {
            let rpc_error: JsonRpcError =
                serde_json::from_value(error.clone()).map_err(HttpClientError::Response)?;
            return Err(HttpClientError::RpcError(rpc_error));
        }

        let Some(result) = response_value.get("result") else {
            return Err(HttpClientError::MissingResult);
        };
        serde_json::from_value(result.clone()).map_err(HttpClientError::Response)
    }

    /// Send a JSON-RPC request and return its `result` member
    pub async fn send_jsonrpc<T: Serialize, R: DeserializeOwned>(
        &self,
        request: JsonRpcRequest<T>,
    ) -> Result<R, HttpClientError> {
        debug!("Sending JSON-RPC request: {}", request.method);
        let body = serde_json::to_value(&request).map_err(HttpClientError::Response)?;
        self.post_rpc(body).await
    }

    /// Get the block template with an optional wallet address.
    ///
    /// When no wallet is supplied the proxy falls back to its default wallet.
    /// `params` is omitted entirely only when `extra_nonce` is also absent;
    /// a wallet-less request that carries an `extra_nonce` (hex) sends params
    /// with just that value: an instance-unique number the proxy may embed
    /// in the coinbase so multiple miners never work on identical templates;
    /// proxies that ignore it are unaffected.
    pub async fn get_block_template(
        &self,
        id: i64,
        wallet_address: Option<String>,
        extra_nonce: Option<String>,
    ) -> Result<GetBlockTemplateResponse, HttpClientError> {
        let request = match wallet_address {
            Some(addr) => JsonRpcRequest::new_getblocktemplate_with_wallet(id, addr, extra_nonce),
            None => {
                // Wallet-less form still carries extra_nonce when present.
                match extra_nonce {
                    Some(en) => JsonRpcRequest {
                        jsonrpc: "2.0".to_string(),
                        method: "getblocktemplate".to_string(),
                        params: Some(GetBlockTemplateParams {
                            wallet_address: None,
                            extra_nonce: Some(en),
                        }),
                        id: Some(id),
                    },
                    None => JsonRpcRequest::new_getblocktemplate(id),
                }
            }
        };
        self.send_jsonrpc(request).await
    }

    /// Submit a pre-built block blob.
    ///
    /// The proxy expects `params` as an array `[blob_hex]`, unlike the
    /// object-shaped params of `JsonRpcRequest`, so the envelope is built
    /// inline. Response handling (HTTP status, RPC error, result) is shared
    /// with the other methods via `post_rpc`.
    pub async fn submit_block_with_blob(
        &self,
        id: i64,
        blob_hex: String,
    ) -> Result<SubmitBlockResponse, HttpClientError> {
        debug!("Submitting block (blob length: {})", blob_hex.len());
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "submitblock",
            "params": [blob_hex],
            "id": id,
        });
        self.post_rpc(body).await
    }

    /// GET /getheight: lightweight tip check (height + top hash, no seed).
    /// Far cheaper than a full getblocktemplate: it skips the node's
    /// GetNewBlockTemplate work (one cheap GET vs a full template fetch).
    pub async fn get_height(&self) -> Result<u64, HttpClientError> {
        let response = self
            .client
            .get(format!("{}/getheight", self.url))
            .send()
            .await
            .map_err(HttpClientError::Request)?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(HttpClientError::HttpStatus { status, body });
        }
        #[derive(serde::Deserialize)]
        struct Tip {
            #[serde(default)]
            height: u64,
        }
        let tip: Tip = response.json().await.map_err(|e| {
            HttpClientError::Response(serde_json::Error::io(std::io::Error::other(e)))
        })?;
        Ok(tip.height)
    }
}
