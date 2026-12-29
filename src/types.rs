// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! JSON-RPC types for xmrig_proxy API

use serde::{Deserialize, Serialize};

/// JSON-RPC 2.0 request envelope sent to xmrig_proxy.
#[derive(Debug, Serialize)]
pub struct JsonRpcRequest<T> {
    pub jsonrpc: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

/// GetBlockTemplate request parameters (only used internally by http_client)
#[derive(Default, Serialize)]
pub struct GetBlockTemplateParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wallet_address: Option<String>,
    /// Instance-unique value: the proxy embeds it in the coinbase so two
    /// miners fetching the same template height mine different blocks.
    /// Proxies that don't use it ignore the field harmlessly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_nonce: Option<String>,
}

/// GetBlockTemplate response: only fields the miner actually consumes
#[derive(Debug, Deserialize)]
pub struct GetBlockTemplateResponse {
    #[serde(default)]
    pub blocktemplate_blob: String,
    #[serde(default)]
    pub seed_hash: String,
    #[serde(default)]
    pub difficulty: u64,
    #[serde(default)]
    pub height: u64,
    #[serde(default)]
    pub reserved_offset: u32,
    #[serde(default)]
    pub min_nonce: u64,
    #[serde(default)]
    pub max_nonce: u64,
}

/// Response to submitblock (acknowledgement).
#[derive(Debug, Deserialize)]
pub struct SubmitBlockResponse {
    #[serde(default)]
    pub status: String,
}

impl JsonRpcRequest<GetBlockTemplateParams> {
    pub fn new_getblocktemplate(id: i64) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            method: "getblocktemplate".to_string(),
            params: None,
            id: Some(id),
        }
    }

    pub fn new_getblocktemplate_with_wallet(
        id: i64,
        wallet_address: String,
        extra_nonce: Option<String>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            method: "getblocktemplate".to_string(),
            params: Some(GetBlockTemplateParams {
                wallet_address: Some(wallet_address),
                extra_nonce,
            }),
            id: Some(id),
        }
    }
}
