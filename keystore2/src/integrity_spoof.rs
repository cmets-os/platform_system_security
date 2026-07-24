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

// Keybox-backed attestation chain injection for Play Integrity spoof.
// User-imported keybox only; never ships a default leaked keybox.

//! Integrity spoof helpers for keystore2 attestation.

use crate::utils::AppUid;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::Certificate::Certificate;
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::KeyCreationResult::KeyCreationResult;
use binder::Strong;
use log::{info, warn};
use packagemanager_aidl::aidl::android::content::pm::IPackageManagerNative::IPackageManagerNative;
use std::fs;
use std::sync::Mutex;
use std::time::SystemTime;

const KEYBOX_PATH: &str = "/data/misc/integrity_spoof/keybox.xml";
const ENABLED_PACKAGES_PATH: &str = "/data/misc/integrity_spoof/enabled_packages";
const RELOAD_TOKEN_PATH: &str = "/data/misc/integrity_spoof/reload_token";

struct SpoofState {
    keybox_mtime: Option<SystemTime>,
    reload_mtime: Option<SystemTime>,
    enabled_mtime: Option<SystemTime>,
    /// Concatenated DER certificates from the imported keybox (leaf → root order as in XML).
    cert_chain_der: Option<Vec<u8>>,
    enabled_packages: Vec<String>,
}

impl SpoofState {
    fn empty() -> Self {
        Self {
            keybox_mtime: None,
            reload_mtime: None,
            enabled_mtime: None,
            cert_chain_der: None,
            enabled_packages: Vec::new(),
        }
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

fn has_pem_private_key(xml: &str) -> bool {
    let begin = xml.contains("-----BEGIN EC PRIVATE KEY-----")
        || xml.contains("-----BEGIN PRIVATE KEY-----")
        || xml.contains("-----BEGIN RSA PRIVATE KEY-----");
    let end = xml.contains("-----END EC PRIVATE KEY-----")
        || xml.contains("-----END PRIVATE KEY-----")
        || xml.contains("-----END RSA PRIVATE KEY-----");
    begin && end
}

fn parse_keybox_chain(xml: &str) -> Option<Vec<u8>> {
    if !xml.contains("<AndroidAttestation>") || !xml.contains("<CertificateChain>") {
        warn!("integrity_spoof: keybox missing AndroidAttestation/CertificateChain");
        return None;
    }
    if !has_pem_private_key(xml) {
        // Refuse keyboxes without a private key PEM; retain previous material via caller.
        warn!("integrity_spoof: keybox missing PEM private key");
        return None;
    }
    let certs = extract_pem_certificates(xml);
    if certs.is_empty() {
        warn!("integrity_spoof: keybox has no certificates");
        return None;
    }
    let mut concat = Vec::new();
    for c in certs {
        concat.extend_from_slice(&c);
    }
    Some(concat)
}

fn reload_state(state: &mut SpoofState) {
    let keybox_mtime = file_mtime(KEYBOX_PATH);
    let reload_mtime = file_mtime(RELOAD_TOKEN_PATH);
    let enabled_mtime = file_mtime(ENABLED_PACKAGES_PATH);

    state.enabled_packages = load_enabled_packages();
    state.reload_mtime = reload_mtime;
    state.enabled_mtime = enabled_mtime;

    match fs::read_to_string(KEYBOX_PATH) {
        Ok(xml) => match parse_keybox_chain(&xml) {
            Some(chain) => {
                info!(
                    "integrity_spoof: loaded keybox chain ({} bytes), {} enabled packages",
                    chain.len(),
                    state.enabled_packages.len()
                );
                state.cert_chain_der = Some(chain);
                state.keybox_mtime = keybox_mtime;
            }
            None => {
                // Keep previous chain on parse failure (hot-reload fallback).
                warn!("integrity_spoof: keybox parse failed; retaining previous material if any");
                if state.cert_chain_der.is_none() {
                    state.keybox_mtime = keybox_mtime;
                }
            }
        },
        Err(_) => {
            // Missing keybox → props-only path; clear chain.
            state.cert_chain_der = None;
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

enum InjectDecision {
    Skip,
    /// Spoof enabled but keybox missing/unusable — leave TEE/RKP chain (props-only fallback).
    FallbackNoKeybox,
    Inject(Vec<u8>),
}

fn decide_inject(caller_uid: AppUid) -> InjectDecision {
    with_state(|state| {
        if !caller_is_spoof_enabled(caller_uid, &state.enabled_packages) {
            return InjectDecision::Skip;
        }
        match &state.cert_chain_der {
            Some(chain) if !chain.is_empty() => InjectDecision::Inject(chain.clone()),
            _ => InjectDecision::FallbackNoKeybox,
        }
    })
}

/// If the caller is in the spoof set and a user keybox is loaded, replace the attestation
/// certificate chain with the imported keybox chain. On any failure, leave the original chain
/// (props-only / stock attestation fallback). Hot-reload is driven by keybox / enabled_packages /
/// reload_token mtimes under `/data/misc/integrity_spoof`.
pub fn maybe_inject_attestation_chain(caller_uid: AppUid, creation: &mut KeyCreationResult) {
    match decide_inject(caller_uid) {
        InjectDecision::Skip => {}
        InjectDecision::FallbackNoKeybox => {
            warn!(
                "integrity_spoof: uid {} spoof-enabled but no usable keybox; keeping original chain",
                caller_uid.0
            );
        }
        InjectDecision::Inject(chain_der) => {
            // Mirror RKP packing: stuff concatenated DER into a single Certificate entry.
            creation.certificateChain =
                vec![Certificate { encodedCertificate: chain_der }];
            info!(
                "integrity_spoof: injected keybox attestation chain for uid {}",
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
