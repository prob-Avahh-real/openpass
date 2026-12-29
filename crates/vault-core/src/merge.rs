use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::aead::sha256_hex;
use crate::error::{VaultError, VaultResult};

/// Deterministic item-level & folder-level merge per `docs/VAULT-FORMAT.md` §5.4.
/// Guarantees zero data loss: concurrent edits on the same item keep the newer winner
/// under the original `id` (with `version = max + 1`) and preserve the other side as a
/// cloned conflict copy with tag `"sync-conflict"`.
pub fn merge_vault_payloads(
    local_json: &str,
    remote_json: &str,
    conflict_timestamp_label: &str,
) -> VaultResult<String> {
    let mut local: Value = serde_json::from_str(local_json)?;
    let remote: Value = serde_json::from_str(remote_json)?;

    let local_vid = local
        .get("vault_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VaultError::InvalidFormat("local payload missing vault_id".to_string()))?;
    let remote_vid = remote
        .get("vault_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VaultError::InvalidFormat("remote payload missing vault_id".to_string()))?;

    if local_vid != remote_vid {
        return Err(VaultError::VaultIdMismatch);
    }

    let merged_folders = merge_folders(
        local.get("folders").and_then(|v| v.as_array()),
        remote.get("folders").and_then(|v| v.as_array()),
    );

    let merged_items = merge_items(
        local.get("items").and_then(|v| v.as_array()),
        remote.get("items").and_then(|v| v.as_array()),
        conflict_timestamp_label,
    )?;

    if let Some(obj) = local.as_object_mut() {
        obj.insert("folders".to_string(), Value::Array(merged_folders));
        obj.insert("items".to_string(), Value::Array(merged_items));
        let local_updated = obj
            .get("updated_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let remote_updated = remote
            .get("updated_at")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if remote_updated > local_updated.as_str() {
            obj.insert(
                "updated_at".to_string(),
                Value::String(remote_updated.to_string()),
            );
        }
    }

    Ok(serde_json::to_string(&local)?)
}

fn merge_folders(local: Option<&Vec<Value>>, remote: Option<&Vec<Value>>) -> Vec<Value> {
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    for f in local.into_iter().flatten() {
        if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
            map.insert(id.to_string(), f.clone());
        }
    }
    for f in remote.into_iter().flatten() {
        if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
            match map.get(id) {
                None => {
                    map.insert(id.to_string(), f.clone());
                }
                Some(existing) => {
                    let ex_u = existing
                        .get("updated_at")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let rem_u = f.get("updated_at").and_then(|v| v.as_str()).unwrap_or("");
                    if rem_u > ex_u {
                        map.insert(id.to_string(), f.clone());
                    }
                }
            }
        }
    }
    map.into_values().collect()
}

fn merge_items(
    local: Option<&Vec<Value>>,
    remote: Option<&Vec<Value>>,
    conflict_timestamp_label: &str,
) -> VaultResult<Vec<Value>> {
    let mut local_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut remote_map: BTreeMap<String, Value> = BTreeMap::new();

    for item in local.into_iter().flatten() {
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            local_map.insert(id.to_string(), item.clone());
        }
    }
    for item in remote.into_iter().flatten() {
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            remote_map.insert(id.to_string(), item.clone());
        }
    }

    let mut all_ids: BTreeMap<String, ()> = BTreeMap::new();
    for k in local_map.keys().chain(remote_map.keys()) {
        all_ids.insert(k.clone(), ());
    }

    let mut out = Vec::with_capacity(all_ids.len());
    for id in all_ids.keys() {
        match (local_map.get(id), remote_map.get(id)) {
            (Some(l), None) => out.push(l.clone()),
            (None, Some(r)) => out.push(r.clone()),
            (Some(l), Some(r)) => {
                let l_ver = item_version(l);
                let r_ver = item_version(r);
                let l_del = is_deleted(l);
                let r_del = is_deleted(r);

                // Rule 2: identical content (excluding updated_at & version)
                if canonical_content_hash(l) == canonical_content_hash(r) {
                    out.push(if r_ver > l_ver { r.clone() } else { l.clone() });
                    continue;
                }

                // Rule 3: soft-delete tombstone handling
                if l_del != r_del {
                    let (tombstone, live, tomb_ver, live_ver) = if l_del {
                        (l, r, l_ver, r_ver)
                    } else {
                        (r, l, r_ver, l_ver)
                    };
                    if tomb_ver > live_ver
                        && canonical_content_hash_ignoring_delete(tombstone)
                            == canonical_content_hash_ignoring_delete(live)
                    {
                        out.push(tombstone.clone());
                    } else {
                        let mut kept = live.clone();
                        ensure_tag(&mut kept, "sync-conflict");
                        set_version(&mut kept, l_ver.max(r_ver) + 1);
                        out.push(kept);
                    }
                    continue;
                }

                // Rule 4: true concurrent edit -> newer wins, loser cloned as conflict copy
                let l_upd = item_updated_at(l);
                let r_upd = item_updated_at(r);
                let local_wins = if l_upd != r_upd {
                    l_upd > r_upd
                } else {
                    canonical_content_hash(l) >= canonical_content_hash(r)
                };

                let (winner_src, loser_src) = if local_wins { (l, r) } else { (r, l) };
                let mut winner = winner_src.clone();
                set_version(&mut winner, l_ver.max(r_ver) + 1);
                out.push(winner);

                let mut conflict_copy = loser_src.clone();
                let new_id = generate_uuid_v4()?;
                if let Some(obj) = conflict_copy.as_object_mut() {
                    obj.insert("id".to_string(), Value::String(new_id));
                    let old_title = obj
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Untitled");
                    obj.insert(
                        "title".to_string(),
                        Value::String(format!("{old_title} (冲突副本 {conflict_timestamp_label})")),
                    );
                }
                ensure_tag(&mut conflict_copy, "sync-conflict");
                set_version(&mut conflict_copy, 1);
                out.push(conflict_copy);
            }
            (None, None) => {}
        }
    }

    Ok(out)
}

fn item_version(v: &Value) -> u64 {
    v.get("version").and_then(|x| x.as_u64()).unwrap_or(1)
}

fn set_version(v: &mut Value, ver: u64) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("version".to_string(), json!(ver));
    }
}

fn is_deleted(v: &Value) -> bool {
    v.get("deleted_at").map(|x| !x.is_null()).unwrap_or(false)
}

fn item_updated_at(v: &Value) -> &str {
    v.get("updated_at").and_then(|x| x.as_str()).unwrap_or("")
}

fn ensure_tag(v: &mut Value, tag: &str) {
    if let Some(obj) = v.as_object_mut() {
        let entry = obj
            .entry("tags".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = entry.as_array_mut() {
            if !arr.iter().any(|t| t.as_str() == Some(tag)) {
                arr.push(Value::String(tag.to_string()));
            }
        }
    }
}

fn canonical_content_hash(v: &Value) -> String {
    let mut cloned = v.clone();
    if let Some(obj) = cloned.as_object_mut() {
        obj.remove("updated_at");
        obj.remove("version");
    }
    sha256_hex(cloned.to_string().as_bytes())
}

fn canonical_content_hash_ignoring_delete(v: &Value) -> String {
    let mut cloned = v.clone();
    if let Some(obj) = cloned.as_object_mut() {
        obj.remove("updated_at");
        obj.remove("version");
        obj.remove("deleted_at");
    }
    sha256_hex(cloned.to_string().as_bytes())
}

fn generate_uuid_v4() -> VaultResult<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| VaultError::RngError(e.to_string()))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}
