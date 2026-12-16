//! Backup files of env projects, protected by a passphrase, which the LPM
//! Vault app and the CLI write and read alike.
//!
//! A file is an 80-byte header, then the payload encrypted with
//! XChaCha20-Poly1305 under a key Argon2id derives from the passphrase.
//! Every integer is big-endian:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 8 | `LPMBKUP\0` |
//! | 8 | 2 | format version, 2 (reads 1 and 2) |
//! | 10 | 1 | key derivation, 1: Argon2id v0x13, 256 MiB, 3 passes, 1 lane |
//! | 11 | 1 | cipher, 1: XChaCha20-Poly1305 |
//! | 12 | 4 | reserved, zero |
//! | 16 | 32 | salt |
//! | 48 | 24 | nonce |
//! | 72 | 8 | length of what follows: ciphertext and 16-byte tag |
//!
//! The header is the associated data, so changing any of it fails
//! decryption. The plaintext is the payload's length as 8 bytes, the
//! payload, then zeros up to the next multiple of 64 KiB, so a file's size
//! shows little about what it holds. Files are at most 64 MiB. A file
//! whose header can't be a readable backup fails before the key is derived.
//!
//! [`payload`] describes what a version 1 payload holds. [`open`] returns the
//! whole plaintext, so a caller can hand the payload on without copying it.
//! The key derivation's memory, the key and every plaintext buffer are wiped
//! when freed; the copies zxcvbn makes of a passphrase aren't, unless the
//! program installs [`WipingAllocator`], as the LPM env engine does.

mod container;
#[cfg(all(test, not(miri)))]
mod freed_memory_probe;
pub mod passphrase;
pub mod payload;
pub mod restore;
pub mod wiping_allocator;

use std::ops::Range;

use zeroize::Zeroizing;

pub use container::{
    ContainerError, FORMAT_VERSION, FORMAT_VERSION_V1, FileInfo, MAX_FILE_BYTES, MAX_PAYLOAD_BYTES,
    PAYLOAD_OFFSET, inspect,
};
pub use passphrase::{GenerateError, Passphrase, PassphraseError, Strength};
pub use payload::{PayloadError, PayloadErrorKind};
pub use wiping_allocator::WipingAllocator;

/// Why a backup couldn't be sealed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SealError {
    /// The passphrase is below [`passphrase::MIN_GUESSES_LOG10`].
    WeakPassphrase(Strength),
    Payload(PayloadError),
    Container(ContainerError),
}

/// Why a backup couldn't be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    Container(ContainerError),
    /// It decrypted, but its payload isn't a valid backup.
    Payload(PayloadError),
}

/// Checks `payload` and the passphrase's strength, then encrypts the
/// payload into a backup file.
pub fn seal(payload: &[u8], passphrase: &Passphrase) -> Result<Vec<u8>, SealError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(SealError::Container(ContainerError::TooLarge));
    }
    let strength = passphrase.strength();
    if !strength.acceptable {
        return Err(SealError::WeakPassphrase(strength));
    }
    payload::validate(payload).map_err(SealError::Payload)?;
    container::seal(payload, passphrase).map_err(SealError::Container)
}

/// A backup's checked payload, inside its decrypted plaintext, which is wiped
/// when dropped.
pub struct OpenedBackup(container::Plaintext);

impl OpenedBackup {
    pub fn format_version(&self) -> u16 {
        self.0.format_version
    }

    pub fn payload(&self) -> &[u8] {
        self.0.payload()
    }

    /// The whole plaintext, in an allocation exactly its length, and where
    /// the payload is in it, for a caller that releases it later.
    pub fn into_plaintext(self) -> (Zeroizing<Vec<u8>>, Range<usize>) {
        let range = PAYLOAD_OFFSET..PAYLOAD_OFFSET + self.0.payload_len;
        (self.0.bytes, range)
    }
}

/// Decrypts a backup file and checks its payload. The passphrase's strength
/// isn't checked again.
pub fn open(file: &[u8], passphrase: &Passphrase) -> Result<OpenedBackup, OpenError> {
    let plaintext = container::open(file, passphrase).map_err(OpenError::Container)?;
    payload::validate_for_version(plaintext.payload(), plaintext.format_version)
        .map_err(OpenError::Payload)?;
    Ok(OpenedBackup(plaintext))
}

/// A backup's checked payload without its `keys`, and the keys' records
/// ([`payload::take_keys`]), inside its decrypted plaintext, which is wiped
/// when dropped.
pub struct SplitBackup {
    format_version: u16,
    bytes: Zeroizing<Vec<u8>>,
    payload: Range<usize>,
    keys: Range<usize>,
}

impl SplitBackup {
    pub fn format_version(&self) -> u16 {
        self.format_version
    }

    pub fn payload(&self) -> &[u8] {
        &self.bytes[self.payload.clone()]
    }

    pub fn keys(&self) -> &[u8] {
        &self.bytes[self.keys.clone()]
    }

    /// The whole plaintext, in an allocation exactly its length, and where
    /// the payload and the keys' records are in it, for a caller that
    /// releases it later.
    pub fn into_plaintext(self) -> (Zeroizing<Vec<u8>>, Range<usize>, Range<usize>) {
        (self.bytes, self.payload, self.keys)
    }
}

/// Decrypts a backup file, checks its payload, and takes its `keys` out of
/// it in place, so a reader of the payload never parses keys as text.
pub fn open_split(file: &[u8], passphrase: &Passphrase) -> Result<SplitBackup, OpenError> {
    let plaintext = container::open(file, passphrase).map_err(OpenError::Container)?;
    let format_version = plaintext.format_version;
    let range = PAYLOAD_OFFSET..PAYLOAD_OFFSET + plaintext.payload_len;
    let mut bytes = plaintext.bytes;
    let (payload, keys) = payload::take_keys_for_version(&mut bytes, range, format_version)
        .map_err(OpenError::Payload)?;
    Ok(SplitBackup {
        format_version,
        bytes,
        payload,
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &[u8] = br#"{"createdAt":1761171075,"producer":{"name":"LPM Vault","version":"1.4.0"},"projects":[{"vaultId":"v1","name":"demo","hidden":false,"cliAccess":"automatic","environments":{"default":{"API_KEY":"sk_test_value"}}}]}"#;

    fn strong() -> Passphrase {
        Passphrase::new(b"harbor velvet ninety cactus orbit maple").expect("passphrase")
    }

    #[test]
    fn a_valid_payload_round_trips_through_a_file() {
        let file = seal(PAYLOAD, &strong()).expect("seal");
        assert_eq!(
            inspect(&file).expect("inspect").format_version,
            FORMAT_VERSION
        );
        assert_eq!(open(&file, &strong()).expect("open").payload(), PAYLOAD);
    }

    const KEYED_PAYLOAD: &str = r#"{"createdAt":1761171075,"keys":{"wrappingKey":"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"},"producer":{"name":"LPM Vault","version":"1.4.0"},"projects":[]}"#;

    #[test]
    fn opening_split_gives_the_payload_without_its_keys_and_their_records() {
        let file = seal(KEYED_PAYLOAD.as_bytes(), &strong()).expect("seal");
        let split = open_split(&file, &strong()).expect("open split");
        assert_eq!(
            split.payload(),
            br#"{"createdAt":1761171075,"producer":{"name":"LPM Vault","version":"1.4.0"},"projects":[]}"#
        );
        let mut record = vec![4];
        record.extend_from_slice(&b"b2".repeat(32));
        assert_eq!(split.keys(), record);
        let (bytes, payload, keys) = split.into_plaintext();
        assert_eq!(bytes.len(), bytes.capacity());
        assert_eq!(keys.start, payload.end);

        let plain = seal(PAYLOAD, &strong()).expect("seal");
        let split = open_split(&plain, &strong()).expect("open split");
        assert_eq!((split.payload(), split.keys()), (PAYLOAD, &[][..]));
    }

    #[test]
    fn sealing_refuses_a_weak_passphrase_before_reading_the_payload() {
        let weak = Passphrase::new(b"password123").expect("passphrase");
        assert!(matches!(
            seal(b"not even json", &weak),
            Err(SealError::WeakPassphrase(strength)) if !strength.acceptable
        ));
    }

    #[test]
    fn sealing_refuses_an_invalid_payload() {
        assert!(matches!(
            seal(b"{}", &strong()),
            Err(SealError::Payload(PayloadError {
                kind: PayloadErrorKind::Structure,
                ..
            }))
        ));
    }

    #[test]
    #[cfg(not(miri))]
    fn checking_or_opening_a_backup_leaves_no_secret_in_freed_memory() {
        use crate::freed_memory_probe::{MARKER, watch};
        let secret = std::str::from_utf8(MARKER).expect("ASCII");
        let head = r#"{"createdAt":0,"producer":{"name":"a","version":"1"},"projects":"#;
        let with_project = |fields: &str| {
            format!(
                r#"{head}[{{"vaultId":"v","name":"n","hidden":false,"cliAccess":"automatic",{fields}}}]}}"#
            )
        };
        // Escapes would make a decoding parser copy the string to decode it.
        let value = format!(r#"{secret}\n\"quoted\"\u0041"#);
        let cases: Vec<String> = vec![
            with_project(&format!(
                r#""environments":{{"default":{{"A":"{value}","B":"{secret}"}}}}"#
            )),
            with_project(&format!(r#""environments":{{"default":"{value}"}}"#)),
            with_project(&format!(
                r#""environments":{{"default":{{"A":["{value}"]}}}}"#
            )),
            with_project(&format!(r#""environments":{{}},"sync":"{value}""#)),
            with_project(&format!(
                r#""environments":{{}},"sync":{{"registry":"https://lpm.dev","scope":"{value}","principalId":"u"}}"#
            )),
            format!(
                r#"{{"createdAt":"{value}","producer":{{"name":"a","version":"1"}},"projects":[]}}"#
            ),
            format!(r#"{{"createdAt":0,"producer":"{value}","projects":[]}}"#),
            format!(r#"{head}"{value}"}}"#),
            format!(r#"{head}["{value}"]}}"#),
            format!(
                r#"{head}[{{"vaultId":"v","name":"n","hidden":"{value}","cliAccess":"automatic","environments":{{}}}}]}}"#
            ),
            format!(
                r#"{head}[{{"vaultId":"v","name":"n","hidden":false,"cliAccess":"{value}","environments":{{}}}}]}}"#
            ),
        ];
        assert_eq!(payload::validate(cases[0].as_bytes()), Ok(()));
        for (index, case) in cases.iter().enumerate() {
            let mut result = Ok(());
            let leaked = watch(|| result = payload::validate(case.as_bytes()));
            assert!(!leaked, "case {index} left the secret in freed memory");
            assert!(
                index == 0 || result.is_err_and(|error| error.kind != PayloadErrorKind::Syntax),
                "case {index} must be read, then refused: {result:?}"
            );
        }
        let file = seal(cases[0].as_bytes(), &strong()).expect("seal");
        let leaked = watch(|| {
            let opened = open(&file, &strong()).expect("open");
            drop(opened);
        });
        assert!(!leaked, "opening left the secret in freed memory");

        let keyed = cases[0].replacen(
            r#"{"createdAt""#,
            r#"{"keys":{"wrappingKey":"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"},"createdAt""#,
            1,
        );
        let file = seal(keyed.as_bytes(), &strong()).expect("seal");
        let leaked = watch(|| {
            let split = open_split(&file, &strong()).expect("open split");
            assert!(!split.keys().is_empty());
            drop(split);
        });
        assert!(!leaked, "opening split left the secret in freed memory");
    }

    #[test]
    #[cfg(not(miri))]
    fn zxcvbn_frees_copies_of_a_passphrase_that_the_wiping_allocator_zeroes() {
        use crate::freed_memory_probe::{MARKER, watch_wiping};
        let passphrase = Passphrase::new(MARKER).expect("passphrase");
        let (held, left) = watch_wiping(|| {
            let _ = passphrase.strength();
        });
        assert!(held, "zxcvbn frees blocks holding the passphrase");
        assert!(!left, "none of them still holds it once wiped");
    }

    #[test]
    fn sealing_refuses_a_payload_written_as_positional_lists() {
        assert!(matches!(
            seal(br#"[0,["lpm","1"],null,[],null]"#, &strong()),
            Err(SealError::Payload(PayloadError {
                kind: PayloadErrorKind::Structure,
                ..
            }))
        ));
    }

    #[test]
    fn opening_with_a_weak_passphrase_is_allowed_because_strength_is_checked_only_when_sealing() {
        let file = seal(PAYLOAD, &strong()).expect("seal");
        let typo = Passphrase::new(b"a").expect("passphrase");
        assert_eq!(
            open(&file, &typo).err(),
            Some(OpenError::Container(ContainerError::WrongPassphrase))
        );
    }

    #[test]
    fn opening_a_file_whose_payload_is_invalid_reports_the_payload() {
        let file = container::seal(b"{\"createdAt\":0}", &strong()).expect("seal");
        assert!(matches!(
            open(&file, &strong()),
            Err(OpenError::Payload(PayloadError {
                kind: PayloadErrorKind::Structure,
                ..
            }))
        ));
    }

    #[test]
    fn format_v2_broker_credentials_round_trip_through_split_key_channel_and_v1_rejects_them() {
        let project = r#"{"vaultId":"proj-1","name":"demo","hidden":false,"cliAccess":"automatic","environments":{}}"#;
        let v2_payload = format!(
            r#"{{"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{project}],"app":{{"protection":{{"proj-1":{{"generation":1}}}},"bindings":{{"proj-1":[{{"bindingId":"b-db"}}]}}}},"keys":{{"brokerCredentials":[{{"vaultId":"proj-1","bindingId":"b-db","credential":"c2VjcmV0LWRiLWNyZWQ="}},{{"credential":"YXBpLXRva2Vu","bindingId":"b-api","vaultId":"proj-1"}}]}}}}"#
        );
        let file = seal(v2_payload.as_bytes(), &strong()).expect("seal v2");
        assert_eq!(inspect(&file).expect("inspect").format_version, 2);

        let opened = open(&file, &strong()).expect("open v2");
        assert_eq!(opened.format_version(), 2);
        assert_eq!(opened.payload(), v2_payload.as_bytes());

        let split = open_split(&file, &strong()).expect("open_split v2");
        assert_eq!(split.format_version(), 2);
        let expected_payload = format!(
            r#"{{"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{project}],"app":{{"protection":{{"proj-1":{{"generation":1}}}},"bindings":{{"proj-1":[{{"bindingId":"b-db"}}]}}}}}}"#
        );
        assert_eq!(split.payload(), expected_payload.as_bytes());

        let mut expected = Vec::new();
        for (vault_id, binding_id, cred) in [
            ("proj-1", "b-db", "c2VjcmV0LWRiLWNyZWQ="),
            ("proj-1", "b-api", "YXBpLXRva2Vu"),
        ] {
            expected.push(payload::BROKER_CREDENTIAL_RECORD);
            expected.extend_from_slice(&(vault_id.len() as u16).to_be_bytes());
            expected.extend_from_slice(vault_id.as_bytes());
            expected.extend_from_slice(&(binding_id.len() as u16).to_be_bytes());
            expected.extend_from_slice(binding_id.as_bytes());
            expected.extend_from_slice(&(cred.len() as u32).to_be_bytes());
            expected.extend_from_slice(cred.as_bytes());
        }
        assert_eq!(split.keys(), expected.as_slice());

        // Format v1 refuses brokerCredentials in keys while accepting standard v1 payloads.
        let v1_with_broker =
            container::seal_version(v2_payload.as_bytes(), &strong(), FORMAT_VERSION_V1)
                .expect("seal v1 raw");
        assert!(matches!(
            open(&v1_with_broker, &strong()),
            Err(OpenError::Payload(PayloadError {
                kind: PayloadErrorKind::Structure,
                ..
            }))
        ));
        let v1_valid =
            container::seal_version(PAYLOAD, &strong(), FORMAT_VERSION_V1).expect("seal v1");
        let opened_v1 = open(&v1_valid, &strong()).expect("open v1");
        assert_eq!(opened_v1.format_version(), FORMAT_VERSION_V1);
        assert_eq!(opened_v1.payload(), PAYLOAD);
    }

    #[test]
    fn broker_credentials_cap_at_1024_bind_to_projects_and_reject_invalid_ids_or_base64() {
        let proj1 = r#"{"vaultId":"proj-1","name":"p1","hidden":false,"cliAccess":"automatic","environments":{}}"#;
        let proj2 = r#"{"vaultId":"proj-2","name":"p2","hidden":false,"cliAccess":"automatic","environments":{}}"#;
        let make = |projects: &str, entries: Vec<String>| {
            format!(
                r#"{{"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{projects}],"keys":{{"brokerCredentials":[{}]}}}}"#,
                entries.join(",")
            )
        };
        let entries_1024: Vec<String> = (0..payload::MAX_BROKER_CREDENTIAL_ENTRIES)
            .map(|i| {
                format!(r#"{{"vaultId":"proj-1","bindingId":"bind-{i}","credential":"AAAA"}}"#)
            })
            .collect();
        let at_cap = make(proj1, entries_1024.clone());
        assert_eq!(payload::validate(at_cap.as_bytes()), Ok(()));

        let mut entries_1025 = entries_1024;
        entries_1025
            .push(r#"{"vaultId":"proj-1","bindingId":"bind-over","credential":"AAAA"}"#.to_owned());
        let over_cap = make(proj1, entries_1025);
        assert_eq!(
            payload::validate(over_cap.as_bytes()).map_err(|e| e.kind),
            Err(PayloadErrorKind::Keys)
        );

        // Orphan brokerCredential referencing an unlisted project is rejected.
        let orphan = make(
            proj1,
            vec![r#"{"vaultId":"proj-other","bindingId":"b1","credential":"AAAA"}"#.to_owned()],
        );
        assert_eq!(
            payload::validate(orphan.as_bytes()).map_err(|e| e.kind),
            Err(PayloadErrorKind::Keys)
        );

        // Duplicate (vaultId, bindingId) rejected; same bindingId across different listed projects accepted.
        let dup = make(
            proj1,
            vec![
                r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AAAA"}"#.to_owned(),
                r#"{"vaultId":"proj-1","bindingId":"b1","credential":"BBBB"}"#.to_owned(),
            ],
        );
        assert_eq!(
            payload::validate(dup.as_bytes()).map_err(|e| e.kind),
            Err(PayloadErrorKind::Keys)
        );
        let distinct_vault = make(
            &format!("{proj1},{proj2}"),
            vec![
                r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AAAA"}"#.to_owned(),
                r#"{"vaultId":"proj-2","bindingId":"b1","credential":"BBBB"}"#.to_owned(),
            ],
        );
        assert_eq!(payload::validate(distinct_vault.as_bytes()), Ok(()));

        // Non-canonical base64, escaped credential, unsafe vaultId, or loose bindingId rejected.
        for bad in [
            r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AB=="}"#,
            r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AAB="}"#,
            r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AAA"}"#,
            r#"{"vaultId":"proj-1","bindingId":"b1","credential":""}"#,
            r#"{"vaultId":"proj-1","bindingId":"b1","credential":"AA\u0041A"}"#,
            r#"{"vaultId":"__bad__","bindingId":"b1","credential":"AAAA"}"#,
            r#"{"vaultId":"proj-1","bindingId":"bad/id","credential":"AAAA"}"#,
            r#"{"vaultId":"proj-1","bindingId":"_leading","credential":"AAAA"}"#,
            r#"{"vaultId":"proj-1","bindingId":"a..b","credential":"AAAA"}"#,
        ] {
            let payload = make(proj1, vec![bad.to_owned()]);
            assert_eq!(
                payload::validate(payload.as_bytes()).map_err(|e| e.kind),
                Err(PayloadErrorKind::Keys),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn in_place_compaction_handles_max_ids_and_credential_first_ordering_at_any_keys_position() {
        let max_v = "v".repeat(128);
        let max_b = "b".repeat(128);
        let big_cred = "QUFB".repeat(16 * 1024); // 64 KiB credential
        let project = format!(
            r#"{{"vaultId":"{max_v}","name":"demo","hidden":false,"cliAccess":"automatic","environments":{{}}}}"#
        );
        let entry =
            format!(r#"{{"credential":"{big_cred}","vaultId":"{max_v}","bindingId":"{max_b}"}}"#);
        let sharing_acct = "0123456789abcdef".repeat(4);
        let sharing_val = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        // Exercise `keys` at the start, middle, and end of the payload, with
        // out-of-order fields in both `sharingKeys` and `brokerCredentials`.
        let cases = [
            format!(
                r#"{{"keys":{{"sharingKeys":[{{"live":"{sharing_val}","pending":"{sharing_val}","account":"{sharing_acct}"}}],"brokerCredentials":[{entry}]}},"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{project}]}}"#
            ),
            format!(
                r#"{{"createdAt":1761171075,"keys":{{"brokerCredentials":[{entry}]}},"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{project}]}}"#
            ),
            format!(
                r#"{{"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{project}],"keys":{{"brokerCredentials":[{entry}]}}}}"#
            ),
        ];
        for (idx, json) in cases.iter().enumerate() {
            let file = seal(json.as_bytes(), &strong()).expect("seal");
            let split = open_split(&file, &strong()).expect("open_split");
            assert!(
                payload::validate(split.payload()).is_ok(),
                "case {idx} remaining payload must be valid JSON"
            );
            let mut cursor = split.keys();
            if idx == 0 {
                assert_eq!(cursor[0], 2);
                assert_eq!(&cursor[33..77], sharing_val.as_bytes());
                assert_eq!(cursor[77], 3);
                assert_eq!(&cursor[110..154], sharing_val.as_bytes());
                cursor = &cursor[154..];
            }
            assert_eq!(cursor[0], payload::BROKER_CREDENTIAL_RECORD);
            assert_eq!(u16::from_be_bytes([cursor[1], cursor[2]]) as usize, 128);
            assert_eq!(&cursor[3..131], max_v.as_bytes());
            assert_eq!(u16::from_be_bytes([cursor[131], cursor[132]]) as usize, 128);
            assert_eq!(&cursor[133..261], max_b.as_bytes());
            assert_eq!(
                u32::from_be_bytes([cursor[261], cursor[262], cursor[263], cursor[264]]) as usize,
                big_cred.len()
            );
            assert_eq!(&cursor[265..], big_cred.as_bytes());
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn opening_split_v2_broker_credentials_leaves_no_secret_in_freed_memory() {
        use crate::freed_memory_probe::{BASE64_MARKER, watch};
        let cred_marker = std::str::from_utf8(BASE64_MARKER).expect("ASCII base64");
        // Negative control: verify the probe detects a leaked copy of BASE64_MARKER.
        let mut leaked_copy = Vec::with_capacity(BASE64_MARKER.len() * 2);
        leaked_copy.extend_from_slice(BASE64_MARKER);
        assert!(
            watch(move || drop(leaked_copy)),
            "probe must detect BASE64_MARKER in freed memory"
        );

        let payload = format!(
            r#"{{"createdAt":1761171075,"producer":{{"name":"LPM Vault","version":"1.5.0"}},"projects":[{{"vaultId":"v1","name":"n","hidden":false,"cliAccess":"automatic","environments":{{}}}}],"keys":{{"brokerCredentials":[{{"credential":"{cred_marker}","vaultId":"v1","bindingId":"b1"}}]}}}}"#
        );
        let file = seal(payload.as_bytes(), &strong()).expect("seal v2");
        let leaked = watch(|| {
            let split = open_split(&file, &strong()).expect("open_split");
            assert!(
                split
                    .keys()
                    .windows(BASE64_MARKER.len())
                    .any(|w| w == BASE64_MARKER)
            );
            drop(split);
        });
        assert!(
            !leaked,
            "opening split v2 backup left broker credential in freed memory"
        );
    }
}
