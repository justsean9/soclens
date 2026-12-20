use crate::providers::routing::{
    resolve_routing_config, resolve_task_model_with_routing, AiTaskKind,
};
use crate::providers::{
    is_keyless_loopback_openai, is_local_openai_compat_target, normalize_openai_compat_base_url,
    resolve_effective_provider, resolve_llm_api_key, resolve_local_probe_plan,
    resolve_provider_base_url, validate_openai_compat_base_url,
};
use chrono::Utc;
use serde::Deserialize;
use soclens_connectors::http_client::{
    build_http_client_with_bypass_proxy, read_bounded_json, HttpClientOptions,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::static_context::StaticContextEntry;
use soclens_core::{AiTaskRoutingConfig, AlertQueueItem, ConnectorSettings, SocLearningEntry};
use soclens_storage::{embeddings_repo, StorageEngine};
use std::collections::HashMap;

const MAX_EMBEDDING_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct OpenAiEmbeddingsResponse {
    #[serde(default)]
    data: Vec<OpenAiEmbeddingDatum>,
}

#[derive(Debug, Deserialize)]
struct OpenAiEmbeddingDatum {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    embedding: Vec<f32>,
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// Pure-Rust cosine similarity between two embedding vectors (`0.0` on empty/mismatched/zero-norm).
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        (dot / denom) as f32
    }
}

/// Call OpenAI-compatible `POST /v1/embeddings` (including keyless loopback) or Ollama
/// `POST /api/embed` (`nomic-embed-text` default) with secret redaction and `llm_bypass_proxy` /
/// `verify_ssl` enforcement. Returns `None` if unconfigured or offline.
pub async fn embed_texts_with_config(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    admin_routing: Option<&AiTaskRoutingConfig>,
    texts: &[String],
) -> Option<Vec<Vec<f32>>> {
    if texts.is_empty() {
        return Some(Vec::new());
    }
    let prov = resolve_effective_provider(settings, None);
    if prov != "openai" && prov != "ollama" {
        return None;
    }

    let key = resolve_llm_api_key(&prov, secrets);
    let raw_base = resolve_provider_base_url(&prov, settings);
    if prov == "openai" && key.is_empty() && !is_keyless_loopback_openai(&prov, &raw_base) {
        return None;
    }

    let routing = resolve_routing_config(settings, admin_routing);
    let model = resolve_task_model_with_routing(settings, &routing, AiTaskKind::Embedding);
    let verify_ssl = settings.effective_verify_ssl();
    let ca_bundle = settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());
    let https_proxy = if routing.llm_bypass_proxy {
        None
    } else {
        settings
            .custom_fields
            .get("https_proxy")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
    };
    let client = build_http_client_with_bypass_proxy(
        &HttpClientOptions {
            verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 15,
            connect_timeout_secs: 5,
        },
        routing.llm_bypass_proxy,
    )
    .ok()?;

    let clean_inputs: Vec<String> = texts
        .iter()
        .map(|t| redact_secrets(t).chars().take(8000).collect())
        .collect();

    if prov == "ollama" {
        let plan = resolve_local_probe_plan(&raw_base).ok()?;
        let mut try_openai = is_local_openai_compat_target(&raw_base);
        if !try_openai {
            let mut req = client
                .post(format!("{}/api/embed", plan.ollama_root))
                .json(&serde_json::json!({ "model": model, "input": clean_inputs }));
            if !key.trim().is_empty() {
                req = req.bearer_auth(key.trim());
            }
            let resp = req.send().await.ok()?;
            if resp.status().is_success() {
                let json = read_bounded_json(resp, MAX_EMBEDDING_RESPONSE_BYTES)
                    .await
                    .ok()?;
                let arr = json.get("embeddings")?.as_array()?;
                let vecs: Option<Vec<Vec<f32>>> = arr
                    .iter()
                    .map(|row| {
                        row.as_array().map(|nums| {
                            nums.iter()
                                .filter_map(|v| v.as_f64().map(|f| f as f32))
                                .collect::<Vec<f32>>()
                        })
                    })
                    .collect();
                let out = vecs?;
                return (out.len() == texts.len()).then_some(out);
            }
            if matches!(resp.status().as_u16(), 404 | 405) {
                crate::providers::invalidate_cached_local_dialect(&plan);
                try_openai = true;
            } else {
                return None;
            }
        }
        if !try_openai {
            return None;
        }
        let mut req = client
            .post(format!("{}/embeddings", plan.openai_base))
            .json(&serde_json::json!({ "model": model, "input": clean_inputs }));
        if !key.trim().is_empty() {
            req = req.bearer_auth(key.trim());
        }
        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json = read_bounded_json(resp, MAX_EMBEDDING_RESPONSE_BYTES)
            .await
            .ok()?;
        let mut parsed: OpenAiEmbeddingsResponse = serde_json::from_value(json).ok()?;
        parsed.data.sort_by_key(|d| d.index);
        if parsed.data.len() != texts.len() {
            return None;
        }
        return Some(parsed.data.into_iter().map(|d| d.embedding).collect());
    }

    let base = normalize_openai_compat_base_url(&raw_base);
    let validated = validate_openai_compat_base_url(&base).ok()?;
    let endpoint = format!("{}/embeddings", validated.as_str().trim_end_matches('/'));
    let body = serde_json::json!({
        "model": model,
        "input": clean_inputs,
    });
    let mut req_builder = client.post(&endpoint);
    if !key.trim().is_empty() {
        req_builder = req_builder.bearer_auth(key.trim());
    }
    let resp = req_builder.json(&body).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json = read_bounded_json(resp, MAX_EMBEDDING_RESPONSE_BYTES)
        .await
        .ok()?;
    let mut parsed: OpenAiEmbeddingsResponse = serde_json::from_value(json).ok()?;
    parsed.data.sort_by_key(|d| d.index);
    if parsed.data.len() != texts.len() {
        return None;
    }
    Some(parsed.data.into_iter().map(|d| d.embedding).collect())
}

/// Fetch a cached embedding vector from `embeddings_repo` or compute and cache it on miss.
#[allow(clippy::too_many_arguments)]
pub async fn get_or_compute_embedding(
    storage: &StorageEngine,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    admin_routing: Option<&AiTaskRoutingConfig>,
    entity_kind: &str,
    entity_id: &str,
    tenant_id: &str,
    text: &str,
) -> Option<Vec<f32>> {
    let routing = resolve_routing_config(settings, admin_routing);
    let model_id = resolve_task_model_with_routing(settings, &routing, AiTaskKind::Embedding);
    let clean_text = redact_secrets(text);
    let content_hash = fnv1a_hex(&clean_text);

    if let Ok(Some(cached)) = embeddings_repo::get_embedding_vector(
        &storage.pool,
        entity_kind,
        entity_id,
        tenant_id,
        &model_id,
    )
    .await
    {
        if cached.content_hash == content_hash {
            let vec = embeddings_repo::bytes_to_f32_vec(&cached.vector_bytes);
            if !vec.is_empty() {
                return Some(vec);
            }
        }
    }

    let mut vecs = embed_texts_with_config(settings, secrets, admin_routing, &[clean_text]).await?;
    let vec = vecs.pop()?;
    if vec.is_empty() {
        return None;
    }
    let rec = embeddings_repo::EmbeddingVectorRecord {
        entity_kind: entity_kind.to_string(),
        entity_id: entity_id.to_string(),
        tenant_id: tenant_id.to_string(),
        model_id,
        content_hash,
        vector_bytes: embeddings_repo::f32_slice_to_bytes(&vec),
        updated_at: Utc::now(),
    };
    let _ = embeddings_repo::upsert_embedding_vector(&storage.pool, &rec).await;
    Some(vec)
}

async fn rerank_by_embedding<T: Clone>(
    storage: &StorageEngine,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    query_text: &str,
    entity_kind: &str,
    items: Vec<T>,
    extract_meta: impl Fn(&T) -> (String, String, String),
) -> Vec<T> {
    if items.len() <= 1 {
        return items;
    }
    let Some(mut q_vecs) =
        embed_texts_with_config(settings, secrets, None, &[query_text.to_string()]).await
    else {
        return items;
    };
    let Some(q_vec) = q_vecs.pop() else {
        return items;
    };
    let routing = resolve_routing_config(settings, None);
    let model_id = resolve_task_model_with_routing(settings, &routing, AiTaskKind::Embedding);

    let metas: Vec<(String, String, String)> = items
        .iter()
        .map(|it| {
            let (id, tenant, body) = extract_meta(it);
            (id, tenant, redact_secrets(&body))
        })
        .collect();
    let mut ids_by_tenant: HashMap<&str, Vec<String>> = HashMap::new();
    for (id, tenant, _) in &metas {
        ids_by_tenant
            .entry(tenant.as_str())
            .or_default()
            .push(id.clone());
    }
    let mut cached_by_key: HashMap<(String, String), Vec<f32>> = HashMap::new();
    for (tenant, ids) in ids_by_tenant {
        if let Ok(found) = embeddings_repo::get_embedding_vectors_batch(
            &storage.pool,
            tenant,
            entity_kind,
            &model_id,
            &ids,
        )
        .await
        {
            for (id, vec) in found {
                if !vec.is_empty() {
                    cached_by_key.insert((tenant.to_string(), id), vec);
                }
            }
        }
    }

    let mut vectors: Vec<Option<Vec<f32>>> = Vec::with_capacity(items.len());
    let mut missing: Vec<(usize, String, String, String)> = Vec::new();
    for (idx, (id, tenant, clean_body)) in metas.into_iter().enumerate() {
        if let Some(vec) = cached_by_key.get(&(tenant.clone(), id.clone())) {
            vectors.push(Some(vec.clone()));
        } else {
            vectors.push(None);
            missing.push((idx, id, tenant, clean_body));
        }
    }
    for chunk in missing.chunks(64) {
        let batch_texts: Vec<String> = chunk.iter().map(|(_, _, _, body)| body.clone()).collect();
        if let Some(computed) = embed_texts_with_config(settings, secrets, None, &batch_texts).await
        {
            for ((idx, id, tenant, body), vec) in chunk.iter().zip(computed) {
                if vec.is_empty() {
                    continue;
                }
                let rec = embeddings_repo::EmbeddingVectorRecord {
                    entity_kind: entity_kind.to_string(),
                    entity_id: id.clone(),
                    tenant_id: tenant.clone(),
                    model_id: model_id.clone(),
                    content_hash: fnv1a_hex(body),
                    vector_bytes: embeddings_repo::f32_slice_to_bytes(&vec),
                    updated_at: Utc::now(),
                };
                let _ = embeddings_repo::upsert_embedding_vector(&storage.pool, &rec).await;
                vectors[*idx] = Some(vec);
            }
        }
    }

    let mut scored = Vec::with_capacity(items.len());
    for (idx, (item, maybe_vec)) in items.into_iter().zip(vectors).enumerate() {
        let sim = maybe_vec
            .as_deref()
            .map_or(0.0, |v| cosine_similarity(&q_vec, v));
        scored.push((sim, idx, item));
    }
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    scored.into_iter().map(|(_, _, item)| item).collect()
}

/// Rerank tenant-isolated learnings by cosine similarity (deterministic pass-through when offline).
pub async fn rerank_learnings(
    storage: &StorageEngine,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    query_text: &str,
    items: Vec<SocLearningEntry>,
) -> Vec<SocLearningEntry> {
    rerank_by_embedding(
        storage,
        settings,
        secrets,
        query_text,
        "learning",
        items,
        |l| {
            (
                l.id.clone(),
                l.tenant_id.clone(),
                format!("{} {}", l.title, l.lesson),
            )
        },
    )
    .await
}

/// Rerank static reference context entries by cosine similarity (deterministic pass-through when offline).
pub async fn rerank_static_context(
    storage: &StorageEngine,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    query_text: &str,
    items: Vec<StaticContextEntry>,
) -> Vec<StaticContextEntry> {
    rerank_by_embedding(
        storage,
        settings,
        secrets,
        query_text,
        "static_context",
        items,
        |s| {
            (
                s.id.clone(),
                s.tenant_id.clone(),
                format!("{} {}", s.key, s.body),
            )
        },
    )
    .await
}

/// Rerank similar alerts by cosine similarity (deterministic pass-through when offline).
pub async fn rerank_similar_alerts(
    storage: &StorageEngine,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    query_text: &str,
    items: Vec<AlertQueueItem>,
) -> Vec<AlertQueueItem> {
    rerank_by_embedding(
        storage,
        settings,
        secrets,
        query_text,
        "alert",
        items,
        |a| {
            (
                a.id.clone(),
                a.tenant_id.clone(),
                format!("{} {}", a.title, a.summary),
            )
        },
    )
    .await
}
