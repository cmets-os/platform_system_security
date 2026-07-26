// Copyright 2026, cmets-os
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Keybox-backed attestation leaf resign for Play Integrity spoof.
// ROM may seed an AOSP software keybox; hardware keyboxes are user-imported only.

//! Integrity spoof helpers for keystore2 attestation resign.

use crate::utils::AppUid;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::Certificate::Certificate;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::KeyCreationResult::KeyCreationResult;
use binder::Strong;
use log::{info, warn};
use packagemanager_aidl::aidl::android::content::pm::IPackageManagerNative::IPackageManagerNative;
use std::fs;
use std::sync::Mutex;
use std::time::SystemTime;

const KEYBOX_PATH: &str = "/data/misc/gms_attest_cfg/keybox.xml";
const ENABLED_PACKAGES_PATH: &str = "/data/misc/gms_attest_cfg/enabled_packages";
const RELOAD_TOKEN_PATH: &str = "/data/misc/gms_attest_cfg/reload_token";

/// Per-algorithm keybox material (PEM private key + DER cert chain, CA/leaf first).
struct AlgoKeybox {
    key_pem: Vec<u8>,
    certs_der: Vec<Vec<u8>>,
}

struct SpoofState {
    keybox_mtime: Option<SystemTime>,
    reload_mtime: Option<SystemTime>,
    enabled_mtime: Option<SystemTime>,
    ecdsa: Option<AlgoKeybox>,
    rsa: Option<AlgoKeybox>,
    enabled_packages: Vec<String>,
}

impl SpoofState {
    fn empty() -> Self {
        Self {
            keybox_mtime: None,
            reload_mtime: None,
            enabled_mtime: None,
            ecdsa: None,
            rsa: None,
            enabled_packages: Vec::new(),
        }
    }

    fn has_usable_keybox(&self) -> bool {
        self.ecdsa.is_some() || self.rsa.is_some()
    }
}

static STATE: Mutex<Option<SpoofState>> = Mutex::new(None);

fn file_mtime(path: &str) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn needs_reload(state: &SpoofState) -> bool {
    file_mtime(KEYBOX_PATH) != state.keybox_mtime
        || file_mtime(RELOAD_TOKEN_PATH) != state.reload_mtime
        || file_mtime(ENABLED_PACKAGES_PATH) != state.enabled_mtime
}

fn load_enabled_packages() -> Vec<String> {
    match fs::read_to_string(ENABLED_PACKAGES_PATH) {
        Ok(text) => text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(|s| s.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for chunk in cleaned.chunks_exact(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                vals[i] = 0;
                continue;
            }
            vals[i] = b64_val(c)?;
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

fn extract_pem_block(xml: &str, begin: &str, end: &str) -> Option<Vec<u8>> {
    let start = xml.find(begin)?;
    let rest = &xml[start..];
    let end_idx = rest.find(end)?;
    let block = &rest[..end_idx + end.len()];
    // Normalize: drop leading whitespace on each line (XML indentation).
    let mut cleaned = String::with_capacity(block.len());
    for line in block.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        cleaned.push_str(t);
        cleaned.push('\n');
    }
    Some(cleaned.into_bytes())
}

fn extract_pem_certificates(xml: &str) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = rest.find("-----END CERTIFICATE-----") else {
            break;
        };
        let body = &rest[..end];
        rest = &rest[end + "-----END CERTIFICATE-----".len()..];
        if let Some(der) = decode_base64_std(body) {
            if !der.is_empty() {
                certs.push(der);
            }
        } else {
            warn!("integrity_spoof: failed to decode PEM certificate");
        }
    }
    certs
}

fn extract_private_key_pem(section: &str) -> Option<Vec<u8>> {
    if let Some(pem) =
        extract_pem_block(section, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----")
    {
        return Some(pem);
    }
    if let Some(pem) =
        extract_pem_block(section, "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")
    {
        return Some(pem);
    }
    extract_pem_block(section, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")
}

fn parse_algo_section(section: &str) -> Option<AlgoKeybox> {
    let key_pem = extract_private_key_pem(section)?;
    let certs_der = extract_pem_certificates(section);
    if certs_der.is_empty() {
        warn!("integrity_spoof: key section has no certificates");
        return None;
    }
    Some(AlgoKeybox { key_pem, certs_der })
}

/// Split keybox XML into `<Key algorithm="...">...</Key>` sections.
fn iter_key_sections(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key ") {
        rest = &rest[start..];
        let Some(tag_end) = rest.find('>') else {
            break;
        };
        let open_tag = &rest[..=tag_end];
        let algo = if open_tag.contains("algorithm=\"ecdsa\"") {
            "ecdsa"
        } else if open_tag.contains("algorithm=\"rsa\"") {
            "rsa"
        } else {
            rest = &rest[tag_end + 1..];
            continue;
        };
        rest = &rest[tag_end + 1..];
        let Some(close) = rest.find("</Key>") else {
            break;
        };
        let body = rest[..close].to_string();
        rest = &rest[close + "</Key>".len()..];
        out.push((algo.to_string(), body));
    }
    out
}

fn parse_keybox(xml: &str) -> (Option<AlgoKeybox>, Option<AlgoKeybox>) {
    if !xml.contains("<AndroidAttestation>") || !xml.contains("<CertificateChain>") {
        warn!("integrity_spoof: keybox missing AndroidAttestation/CertificateChain");
        return (None, None);
    }
    let mut ecdsa = None;
    let mut rsa = None;
    for (algo, section) in iter_key_sections(xml) {
        match parse_algo_section(&section) {
            Some(mat) if algo == "ecdsa" && ecdsa.is_none() => ecdsa = Some(mat),
            Some(mat) if algo == "rsa" && rsa.is_none() => rsa = Some(mat),
            Some(_) => {}
            None => warn!("integrity_spoof: failed to parse keybox Key algorithm={algo}"),
        }
    }
    if ecdsa.is_none() && rsa.is_none() {
        // Fallback: whole-document private key + certs (single-key keyboxes).
        if let Some(mat) = parse_algo_section(xml) {
            let pem = String::from_utf8_lossy(&mat.key_pem);
            if pem.contains("EC PRIVATE KEY") {
                ecdsa = Some(mat);
            } else {
                rsa = Some(mat);
            }
        }
    }
    (ecdsa, rsa)
}

fn reload_state(state: &mut SpoofState) {
    let keybox_mtime = file_mtime(KEYBOX_PATH);
    let reload_mtime = file_mtime(RELOAD_TOKEN_PATH);
    let enabled_mtime = file_mtime(ENABLED_PACKAGES_PATH);

    state.enabled_packages = load_enabled_packages();
    state.reload_mtime = reload_mtime;
    state.enabled_mtime = enabled_mtime;

    match fs::read_to_string(KEYBOX_PATH) {
        Ok(xml) => {
            let (ecdsa, rsa) = parse_keybox(&xml);
            if ecdsa.is_some() || rsa.is_some() {
                info!(
                    "integrity_spoof: loaded keybox (ecdsa={}, rsa={}), {} enabled packages",
                    ecdsa.is_some(),
                    rsa.is_some(),
                    state.enabled_packages.len()
                );
                state.ecdsa = ecdsa;
                state.rsa = rsa;
                state.keybox_mtime = keybox_mtime;
            } else {
                // Keep previous material on parse failure (hot-reload fallback).
                warn!("integrity_spoof: keybox parse failed; retaining previous material if any");
                if !state.has_usable_keybox() {
                    state.keybox_mtime = keybox_mtime;
                }
            }
        }
        Err(_) => {
            // Missing keybox → props-only path; clear material.
            state.ecdsa = None;
            state.rsa = None;
            state.keybox_mtime = keybox_mtime;
        }
    }
}

fn with_state<R>(f: impl FnOnce(&SpoofState) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        let mut s = SpoofState::empty();
        reload_state(&mut s);
        *guard = Some(s);
    } else if let Some(s) = guard.as_mut() {
        if needs_reload(s) {
            reload_state(s);
        }
    }
    f(guard.as_ref().unwrap())
}

fn packages_for_uid(uid: AppUid) -> Vec<String> {
    let pm: Strong<dyn IPackageManagerNative> = match binder::get_interface("package_native") {
        Ok(pm) => pm,
        Err(e) => {
            warn!("integrity_spoof: package_native unavailable: {e:?}");
            return Vec::new();
        }
    };
    match pm.getPackageInfoWithSigningInfoForUid(uid.0 as i32) {
        Ok(Some(infos)) => infos
            .into_iter()
            .flatten()
            .map(|i| i.packageName)
            .filter(|n| !n.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn caller_is_spoof_enabled(uid: AppUid, enabled: &[String]) -> bool {
    if enabled.is_empty() {
        return false;
    }
    let pkgs = packages_for_uid(uid);
    pkgs.iter().any(|p| enabled.iter().any(|e| e == p))
}

fn resign_leaf(leaf_der: &[u8], ca_der: &[u8], key_pem: &[u8]) -> Option<Vec<u8>> {
    match keystore2_crypto::resign_attestation_leaf(leaf_der, ca_der, key_pem) {
        Ok(der) => Some(der),
        Err(e) => {
            warn!("integrity_spoof: resign failed: {e}");
            None
        }
    }
}

enum ResignDecision {
    Skip,
    /// Spoof enabled but keybox missing/unusable — leave TEE/RKP chain (props-only fallback).
    FallbackNoKeybox,
    /// Resign failed — keep original KeyMint chain (do not static-inject).
    FallbackResignFailed,
    Resign { new_leaf: Vec<u8>, chain: Vec<Vec<u8>> },
}

fn signing_cert_expired(algo: &AlgoKeybox) -> bool {
    let Some(ca) = algo.certs_der.first() else {
        return true;
    };
    match keystore2_crypto::cert_not_after_unix(ca) {
        Ok(not_after) => {
            let now = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            not_after < now
        }
        Err(e) => {
            warn!("integrity_spoof: cannot read signing cert notAfter: {e}");
            true
        }
    }
}

fn try_resign_algo(algo: &AlgoKeybox, leaf_der: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    if signing_cert_expired(algo) {
        warn!("integrity_spoof: signing cert expired; skipping algorithm");
        return None;
    }
    let ca = algo.certs_der.first()?;
    let new_leaf = resign_leaf(leaf_der, ca, &algo.key_pem)?;
    Some((new_leaf, algo.certs_der.clone()))
}

fn decide_resign(caller_uid: AppUid, leaf_der: &[u8]) -> ResignDecision {
    with_state(|state| {
        if !caller_is_spoof_enabled(caller_uid, &state.enabled_packages) {
            return ResignDecision::Skip;
        }
        if !state.has_usable_keybox() {
            return ResignDecision::FallbackNoKeybox;
        }
        let prefer_ec = keystore2_crypto::attestation_leaf_key_is_ec(leaf_der).unwrap_or(true);
        let (first, second) = if prefer_ec {
            (state.ecdsa.as_ref(), state.rsa.as_ref())
        } else {
            (state.rsa.as_ref(), state.ecdsa.as_ref())
        };
        if let Some(algo) = first {
            if let Some((new_leaf, chain)) = try_resign_algo(algo, leaf_der) {
                return ResignDecision::Resign { new_leaf, chain };
            }
        }
        if let Some(algo) = second {
            if let Some((new_leaf, chain)) = try_resign_algo(algo, leaf_der) {
                return ResignDecision::Resign { new_leaf, chain };
            }
        }
        ResignDecision::FallbackResignFailed
    })
}

/// If the caller is in the spoof set and a keybox with usable private key is loaded, re-sign the
/// KeyMint attestation leaf with that key and attach the keybox certificate chain. On missing
/// keybox or resign failure, leave the original chain (props-only / stock attestation). Hot-reload
/// is driven by keybox / enabled_packages / reload_token mtimes under `/data/misc/gms_attest_cfg`.
pub fn maybe_resign_attestation_chain(caller_uid: AppUid, creation: &mut KeyCreationResult) {
    if creation.certificateChain.is_empty() {
        return;
    }
    let leaf_der = creation.certificateChain[0].encodedCertificate.clone();
    if leaf_der.is_empty() {
        return;
    }

    match decide_resign(caller_uid, &leaf_der) {
        ResignDecision::Skip => {}
        ResignDecision::FallbackNoKeybox => {
            warn!(
                "integrity_spoof: uid {} spoof-enabled but no usable keybox; keeping original chain",
                caller_uid.0
            );
        }
        ResignDecision::FallbackResignFailed => {
            warn!(
                "integrity_spoof: uid {} resign failed; keeping original KeyMint chain",
                caller_uid.0
            );
        }
        ResignDecision::Resign { new_leaf, chain } => {
            // Leaf as entry[0]; remainder as individual cert entries (store_new_key untangles).
            let mut out = Vec::with_capacity(1 + chain.len());
            out.push(Certificate { encodedCertificate: new_leaf });
            for c in chain {
                out.push(Certificate { encodedCertificate: c });
            }
            creation.certificateChain = out;
            info!(
                "integrity_spoof: resigned attestation leaf for uid {}",
                caller_uid.0
            );
        }
    }
}

/// Drop cached keybox/policy so the next attestation re-reads store files (hot-reload).
pub fn invalidate_cache() {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}
