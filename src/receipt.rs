use crate::{
    config::config_dir_path, ledger::now, runner::attestation::VerificationAttestation,
    status::print_json,
};
use clap::{Args, Subcommand};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

const HMAC_BLOCK_LEN: usize = 64;
const KEY_LEN: usize = 32;
const KEY_ID_DOMAIN: &[u8] = b"chain-home-key-id:v1\0";
const RECEIPT_VERSION: u32 = 1;
const MAX_RECEIPT_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    VerificationAttestation,
    DatasetDiff,
    DiffAuditVerdict,
    TxCommit,
    MergeReceipt,
    HumanApproval,
    ChecklistState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedReceipt<T> {
    pub version: u32,
    pub kind: ReceiptKind,
    pub key_id: String,
    pub issued_at: i64,
    pub payload: T,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptVerifyResult {
    pub valid: bool,
    pub key_id: String,
    pub expected_key_id: String,
    pub kind: Option<ReceiptKind>,
    pub reason: String,
}

pub fn default_key_path() -> PathBuf {
    config_dir_path().join("receipt.key")
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; HMAC_BLOCK_LEN];
    if key.len() > HMAC_BLOCK_LEN {
        let hashed = Sha256::digest(key);
        padded[..32].copy_from_slice(&hashed);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK_LEN];
    let mut opad = [0x5cu8; HMAC_BLOCK_LEN];
    for i in 0..HMAC_BLOCK_LEN {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn hex_decode_32_strict(input: &str) -> io::Result<[u8; KEY_LEN]> {
    let bytes = input.as_bytes();
    if bytes.len() != KEY_LEN * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "receipt key or signature must be 64 lowercase hex characters",
        ));
    }
    let mut out = [0u8; KEY_LEN];
    for i in 0..KEY_LEN {
        let hi = hex_nibble_lower(bytes[i * 2]).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid lowercase hex digit")
        })?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1]).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid lowercase hex digit")
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn canonicalize_value(value: &Value, out: &mut Vec<u8>) -> io::Result<()> {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded = serde_json::to_string(k)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.extend_from_slice(encoded.as_bytes());
                out.push(b':');
                canonicalize_value(v, out)?;
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                canonicalize_value(item, out)?;
            }
            out.push(b']');
        }
        other => {
            let encoded = serde_json::to_vec(other)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            out.extend_from_slice(&encoded);
        }
    }
    Ok(())
}

pub fn canonical_json_bytes(value: &Value) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    canonicalize_value(value, &mut out)?;
    Ok(out)
}

pub fn key_id(key: &[u8; KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(key);
    hex_encode(&hasher.finalize()[..8])
}

pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    private_mode: bool,
) -> io::Result<Vec<u8>> {
    let pre = fs::symlink_metadata(path)?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected regular non-symlink file",
        ));
    }
    if pre.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded size limit",
        ));
    }
    let file = fs::File::open(path)?;
    let post = file.metadata()?;
    if !post.file_type().is_file() || post.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opened file failed regular-file verification",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file replaced concurrently while opening",
            ));
        }
        if private_mode && post.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receipt key permissions must exclude group and other access (0600)",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew beyond bounded size limit while reading",
        ));
    }
    Ok(bytes)
}

pub fn load_key_strict(key_path: &Path) -> io::Result<[u8; KEY_LEN]> {
    let bytes = read_regular_file_bounded(key_path, 256, true)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "receipt key must be UTF-8"))?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    hex_decode_32_strict(trimmed)
}

fn ensure_private_parent(parent: &Path) -> io::Result<()> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if parent.exists() {
        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "receipt key parent must be a real non-symlink directory",
            ));
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(parent)
}

pub fn ensure_or_load_key(key_path: &Path) -> io::Result<[u8; KEY_LEN]> {
    match fs::symlink_metadata(key_path) {
        Ok(_) => return load_key_strict(key_path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let parent = key_path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_parent(parent)?;
    let mut secret = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let encoded = format!("{}\n", hex_encode(&secret));
    let tmp = parent.join(format!(".receipt.key.tmp-{:016x}", rand::random::<u64>()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = opts.open(&tmp).and_then(|mut file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(encoded.as_bytes())?;
        file.sync_all()
    });
    if let Err(e) = write_res {
        drop(fs::remove_file(&tmp));
        return Err(e);
    }
    // Atomic publish avoids exposing an empty key file to concurrent readers.
    let link_res = fs::hard_link(&tmp, key_path);
    drop(fs::remove_file(&tmp));
    match link_res {
        Ok(()) => Ok(secret),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load_key_strict(key_path),
        Err(e) => Err(e),
    }
}

fn receipt_signing_message(
    version: u32,
    kind: ReceiptKind,
    key_id: &str,
    issued_at: i64,
    payload: &Value,
) -> io::Result<Vec<u8>> {
    let envelope = serde_json::json!({
        "version": version,
        "kind": kind,
        "keyId": key_id,
        "issuedAt": issued_at,
        "payload": payload,
    });
    let mut msg = Vec::from(b"chain-home-receipt:v1\0".as_slice());
    msg.extend_from_slice(&canonical_json_bytes(&envelope)?);
    Ok(msg)
}

pub fn sign_receipt<T: Serialize>(
    kind: ReceiptKind,
    payload: T,
    issued_at: i64,
    key: &[u8; KEY_LEN],
) -> io::Result<SignedReceipt<T>> {
    let value = serde_json::to_value(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let kid = key_id(key);
    let msg = receipt_signing_message(RECEIPT_VERSION, kind, &kid, issued_at, &value)?;
    let mac = hmac_sha256(key, &msg);
    Ok(SignedReceipt {
        version: RECEIPT_VERSION,
        kind,
        key_id: kid,
        issued_at,
        payload,
        signature: hex_encode(&mac),
    })
}

pub fn verify_receipt_value(
    receipt: &SignedReceipt<Value>,
    key: &[u8; KEY_LEN],
) -> ReceiptVerifyResult {
    let expected_kid = key_id(key);
    let fail = |reason: &str| ReceiptVerifyResult {
        valid: false,
        key_id: receipt.key_id.clone(),
        expected_key_id: expected_kid.clone(),
        kind: Some(receipt.kind),
        reason: reason.into(),
    };
    if receipt.version != RECEIPT_VERSION {
        return fail("unsupported receipt version");
    }
    if receipt
        .key_id
        .as_bytes()
        .ct_eq(expected_kid.as_bytes())
        .unwrap_u8()
        != 1
    {
        return fail("key id mismatch");
    }
    let Ok(provided) = hex_decode_32_strict(&receipt.signature) else {
        return fail("malformed signature");
    };
    let Ok(msg) = receipt_signing_message(
        receipt.version,
        receipt.kind,
        &receipt.key_id,
        receipt.issued_at,
        &receipt.payload,
    ) else {
        return fail("cannot serialize receipt payload");
    };
    let expected_mac = hmac_sha256(key, &msg);
    if provided.ct_eq(&expected_mac).unwrap_u8() != 1 {
        return fail("signature mismatch");
    }
    ReceiptVerifyResult {
        valid: true,
        key_id: receipt.key_id.clone(),
        expected_key_id: expected_kid,
        kind: Some(receipt.kind),
        reason: "verified".into(),
    }
}

fn attestation_signing_message(att: &VerificationAttestation) -> io::Result<Vec<u8>> {
    let mut value =
        serde_json::to_value(att).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("receiptSig");
        obj.remove("receiptKeyId");
    }
    let mut msg = Vec::from(b"chain-home-attestation:v1\0".as_slice());
    msg.extend_from_slice(&canonical_json_bytes(&value)?);
    Ok(msg)
}

pub fn sign_canonical_json(
    domain: &str,
    payload: &Value,
    key: &[u8; KEY_LEN],
) -> io::Result<(String, String)> {
    let mut msg = Vec::with_capacity(domain.len() + 1);
    msg.extend_from_slice(domain.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&canonical_json_bytes(payload)?);
    let sig = hex_encode(&hmac_sha256(key, &msg));
    Ok((sig, key_id(key)))
}

pub fn verify_canonical_json(
    domain: &str,
    payload: &Value,
    sig: &str,
    kid: &str,
    key: &[u8; KEY_LEN],
) -> io::Result<bool> {
    let expected_kid = key_id(key);
    if kid.as_bytes().ct_eq(expected_kid.as_bytes()).unwrap_u8() != 1 {
        return Ok(false);
    }
    let Ok(provided) = hex_decode_32_strict(sig) else {
        return Ok(false);
    };
    let mut msg = Vec::with_capacity(domain.len() + 1);
    msg.extend_from_slice(domain.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&canonical_json_bytes(payload)?);
    let expected_mac = hmac_sha256(key, &msg);
    Ok(provided.ct_eq(&expected_mac).unwrap_u8() == 1)
}

pub fn sign_attestation_fields(
    att: &VerificationAttestation,
    key: &[u8; KEY_LEN],
) -> io::Result<(String, String)> {
    let msg = attestation_signing_message(att)?;
    let sig = hex_encode(&hmac_sha256(key, &msg));
    Ok((sig, key_id(key)))
}

pub fn verify_attestation_fields(
    att: &VerificationAttestation,
    key: &[u8; KEY_LEN],
) -> io::Result<bool> {
    let (Some(sig), Some(kid)) = (att.receipt_sig.as_deref(), att.receipt_key_id.as_deref()) else {
        return Ok(false);
    };
    let expected_kid = key_id(key);
    if kid.as_bytes().ct_eq(expected_kid.as_bytes()).unwrap_u8() != 1 {
        return Ok(false);
    }
    let Ok(provided) = hex_decode_32_strict(sig) else {
        return Ok(false);
    };
    let msg = attestation_signing_message(att)?;
    let expected_mac = hmac_sha256(key, &msg);
    Ok(provided.ct_eq(&expected_mac).unwrap_u8() == 1)
}

#[derive(Args)]
pub struct ReceiptArgs {
    #[command(subcommand)]
    command: ReceiptCommand,
}

#[derive(Subcommand)]
enum ReceiptCommand {
    #[command(about = "서명 키 식별자(keyId)만 출력(키 원문 미노출)")]
    KeyId {
        #[arg(long, help = "서명 키 경로")]
        key: Option<PathBuf>,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
    #[command(about = "서명된 영수증 또는 VerificationAttestation 무결성 검증")]
    Verify {
        file: PathBuf,
        #[arg(long, help = "검증 키 경로")]
        key: Option<PathBuf>,
        #[arg(long, help = "JSON으로 출력")]
        json: bool,
    },
}

pub(crate) fn read_bounded_json(path: &Path) -> io::Result<Value> {
    let bytes = read_regular_file_bounded(path, MAX_RECEIPT_FILE_BYTES, false)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn save_signed_receipt<T: Serialize>(
    path: &Path,
    kind: ReceiptKind,
    payload: T,
    key_path: &Path,
) -> io::Result<SignedReceipt<T>> {
    let key = ensure_or_load_key(key_path)?;
    let receipt = sign_receipt(kind, payload, now(), &key)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    crate::ledger::atomic_json(path, &receipt)?;
    Ok(receipt)
}

pub fn run(args: ReceiptArgs) -> io::Result<i32> {
    match args.command {
        ReceiptCommand::KeyId { key, json } => {
            let path = key.unwrap_or_else(default_key_path);
            let loaded = load_key_strict(&path)?;
            let kid = key_id(&loaded);
            if json {
                print_json(&serde_json::json!({ "keyId": kid }))?;
            } else {
                println!("{kid}");
            }
            Ok(0)
        }
        ReceiptCommand::Verify { file, key, json } => {
            let key_path = key.unwrap_or_else(default_key_path);
            let loaded = load_key_strict(&key_path)?;
            let raw = read_bounded_json(&file)?;
            let result =
                if let Ok(receipt) = serde_json::from_value::<SignedReceipt<Value>>(raw.clone()) {
                    verify_receipt_value(&receipt, &loaded)
                } else if let Ok(att) = serde_json::from_value::<VerificationAttestation>(raw) {
                    let valid = verify_attestation_fields(&att, &loaded)?;
                    ReceiptVerifyResult {
                        valid,
                        key_id: att.receipt_key_id.unwrap_or_default(),
                        expected_key_id: key_id(&loaded),
                        kind: Some(ReceiptKind::VerificationAttestation),
                        reason: if valid {
                            "verified".into()
                        } else {
                            "attestation signature invalid or missing".into()
                        },
                    }
                } else {
                    ReceiptVerifyResult {
                        valid: false,
                        key_id: String::new(),
                        expected_key_id: key_id(&loaded),
                        kind: None,
                        reason: "unrecognized receipt format".into(),
                    }
                };
            if json {
                print_json(&result)?;
            } else if result.valid {
                println!("[RECEIPT-VERIFY] PASS key_id={}", result.key_id);
            } else {
                println!("[RECEIPT-VERIFY] FAIL reason={}", result.reason);
            }
            Ok(if result.valid { 0 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::attestation::{GateSource, VerifyExecutionMode};
    use crate::test_support::TempDir;

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hex_encode(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        assert_eq!(
            hex_encode(&hmac_sha256(&key3, &data3)),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn canonical_json_and_receipt_verify_reject_tampering_and_unknown_fields() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"d":4,"c":3}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"c":3,"d":4},"b":1}"#).unwrap();
        assert_eq!(
            canonical_json_bytes(&a).unwrap(),
            canonical_json_bytes(&b).unwrap()
        );

        let key = [0x42u8; KEY_LEN];
        let wrong_key = [0x43u8; KEY_LEN];
        let receipt = sign_receipt(ReceiptKind::MergeReceipt, a, 1_700_000_000, &key).unwrap();
        assert!(verify_receipt_value(&receipt, &key).valid);
        assert!(!verify_receipt_value(&receipt, &wrong_key).valid);

        let mut tampered = receipt.clone();
        tampered.signature = tampered.signature.to_ascii_uppercase();
        assert!(!verify_receipt_value(&tampered, &key).valid);

        let mut with_extra = serde_json::to_value(&receipt).unwrap();
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("injected".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<SignedReceipt<Value>>(with_extra).is_err());
    }

    #[test]
    fn key_generation_permissions_and_symlink_rejection() {
        let temp = TempDir::new();
        let key_path = temp.0.join("cfg").join("receipt.key");
        let created = ensure_or_load_key(&key_path).unwrap();
        let reloaded = ensure_or_load_key(&key_path).unwrap();
        assert_eq!(created, reloaded);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(key_path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_key_strict(&key_path).is_err());

            let link_path = temp.0.join("receipt-link.key");
            std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
            assert!(ensure_or_load_key(&link_path).is_err());
        }
    }

    #[test]
    fn attestation_fields_sign_and_detect_mutation() {
        let key = [0x11u8; KEY_LEN];
        let mut att = VerificationAttestation {
            run_id: "ORCH-1".into(),
            timestamp: 1_700_000_000,
            repo_hash: "a".repeat(64),
            source: GateSource::TrustedVerifyCmd,
            official: true,
            valid: true,
            dirty_during_verify: false,
            execution_mode: VerifyExecutionMode::CleanCheckout,
            tree_hash: "b".repeat(40),
            exclude_hash: "c".repeat(64),
            cmd_hash: "d".repeat(64),
            exit_code: 0,
            timed_out: false,
            test_files_changed: false,
            receipt_sig: None,
            receipt_key_id: None,
        };
        let (sig, kid) = sign_attestation_fields(&att, &key).unwrap();
        att.receipt_sig = Some(sig);
        att.receipt_key_id = Some(kid);
        assert!(verify_attestation_fields(&att, &key).unwrap());
        att.official = false;
        assert!(!verify_attestation_fields(&att, &key).unwrap());
    }
}
