pub mod args;
pub mod cli;
pub mod cloudformation;
pub mod crypto;
pub mod errors;

mod template;
mod value;
mod vault;

// Expose `Vault` and `Value` so they can be used as if they were defined here
pub use crate::args::run_cli;
pub use crate::args::run_cli_with_args;
pub use crate::value::Value;
pub use crate::vault::Vault;

use std::fmt;

use aws_config::meta::region::RegionProviderChain;
use aws_config::{Region, SdkConfig};
use aws_sdk_s3::types::{Error as S3Error, ObjectIdentifier};
use aws_sdk_sts::config::Credentials;

use crate::cloudformation::CloudFormationStackData;
use crate::errors::VaultError;

/// Object name suffix of the KMS encrypted data key of a secret.
const DATA_KEY_SUFFIX: &str = ".key";
/// Object name suffix of the AES-GCM ciphertext of a secret.
const CIPHERTEXT_SUFFIX: &str = ".aesgcm.encrypted";
/// Object name suffix of the metadata JSON of a secret.
const META_SUFFIX: &str = ".meta";
/// Placeholder that debug output prints in place of a secret.
pub(crate) const REDACTED: &str = "<redacted>";
/// Placeholder for an object key or error code missing from an S3 `DeleteObjects` error entry.
const UNKNOWN_S3_ERROR_FIELD: &str = "unknown";

/// Result data for initializing a new vault stack.
#[derive(Debug, Clone)]
pub enum CreateStackResult {
    /// Vault stack has already been initialized.
    Exists { data: CloudFormationStackData },
    /// Vault stack exists but is not in a usable state.
    ExistsWithFailedState { data: CloudFormationStackData },
    /// A new vault stack has been created.
    Created {
        stack_name: String,
        stack_id: String,
        region: Region,
    },
}

/// Result data for updating the vault stack.
#[derive(Debug, Clone)]
pub enum UpdateStackResult {
    /// Vault stack is up to date. No update needed.
    UpToDate { data: CloudFormationStackData },
    /// Vault stack was updated.
    Updated {
        stack_id: String,
        previous_version: u32,
        new_version: u32,
    },
}

/// Optional parameters for a `Vault` instance.
///
/// `Debug` shows whether `iam_secret` is set but never its value.
#[derive(Default, Clone)]
pub struct VaultConfig {
    pub vault_stack: Option<String>,
    pub region: Option<String>,
    pub bucket: Option<String>,
    pub key: Option<String>,
    pub prefix: Option<String>,
    pub profile: Option<String>,
    pub iam_id: Option<String>,
    pub iam_secret: Option<String>,
}

/// S3 object identifier names for a single value.
#[derive(Debug, Clone)]
pub(crate) struct S3DataKeys {
    key: String,
    cipher: String,
    meta: String,
}

impl fmt::Debug for VaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultConfig")
            .field("vault_stack", &self.vault_stack)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("prefix", &self.prefix)
            .field("profile", &self.profile)
            .field("iam_id", &self.iam_id)
            .field("iam_secret", &self.iam_secret.as_ref().map(|_| REDACTED))
            .finish()
    }
}

impl S3DataKeys {
    fn new(name: &str) -> Self {
        Self {
            key: format!("{name}{DATA_KEY_SUFFIX}"),
            cipher: format!("{name}{CIPHERTEXT_SUFFIX}"),
            meta: format!("{name}{META_SUFFIX}"),
        }
    }

    /// Return key strings as an array for easy iteration.
    const fn as_array(&self) -> [&str; 3] {
        [self.key.as_str(), self.cipher.as_str(), self.meta.as_str()]
    }

    /// Convert keys to S3 object identifiers.
    fn to_object_identifiers(&self) -> Result<Vec<ObjectIdentifier>, VaultError> {
        self.as_array()
            .iter()
            .map(|key| {
                ObjectIdentifier::builder()
                    .set_key(Some((*key).to_string()))
                    .build()
                    .map_err(VaultError::from)
            })
            .collect()
    }
}

/// Return an error naming every object that a `DeleteObjects` request failed to delete.
///
/// S3 reports per-object failures in the response body of a successful request,
/// so the caller passes the `errors()` of the `DeleteObjects` output here.
/// The error lists each object key with its S3 error code and leaves out the messages.
///
/// # Errors
///
/// Returns `VaultError::S3DeleteObjectsPartialError` when the list is not empty.
pub(crate) fn check_delete_objects_errors(errors: &[S3Error]) -> Result<(), VaultError> {
    if errors.is_empty() {
        return Ok(());
    }
    let failures = errors
        .iter()
        .map(|error| {
            format!(
                "{} ({})",
                error.key().unwrap_or(UNKNOWN_S3_ERROR_FIELD),
                error.code().unwrap_or(UNKNOWN_S3_ERROR_FIELD)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(VaultError::S3DeleteObjectsPartialError { failures })
}

/// Return possible env variable value as Option.
#[inline]
#[must_use]
pub fn get_env_variable(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Return the secret name for an S3 object key that holds a secret's ciphertext.
///
/// Returns `None` for the data key, metadata, and any unrelated objects in the bucket.
#[must_use]
pub fn secret_name_from_object_key(object_key: &str) -> Option<&str> {
    object_key.strip_suffix(CIPHERTEXT_SUFFIX)
}

/// Return the key name prefix with a trailing `/`, or an empty string when no prefix is used.
#[must_use]
pub fn normalize_prefix(mut prefix: String) -> String {
    if !prefix.is_empty() && !prefix.ends_with('/') {
        prefix.push('/');
    }
    prefix
}

/// Get AWS SDK config from optional arguments.
///
/// Uses the following priority:
/// 1. Use `id` and `secret` if provided.
/// 2. Use the specified profile name if available.
/// 3. Fallback to environment variables and defaults.
#[must_use]
pub async fn resolve_aws_config_from_args(
    region: Option<String>,
    profile: Option<String>,
    iam_id: Option<String>,
    iam_secret: Option<String>,
) -> SdkConfig {
    if let (Some(id), Some(secret)) = (iam_id, iam_secret) {
        get_aws_config_from_credentials(&id, &secret, region).await
    } else {
        get_aws_config(region, profile).await
    }
}

/// Return AWS SDK config with optional region name to use.
#[inline]
#[must_use]
pub async fn get_aws_config(region: Option<String>, profile: Option<String>) -> SdkConfig {
    profile
        .map_or_else(aws_config::from_env, |profile| {
            aws_config::from_env().profile_name(profile)
        })
        .region(get_region_provider(region))
        .load()
        .await
}

/// Return AWS SDK config from id and secret with optional region name to use.
#[inline]
#[must_use]
async fn get_aws_config_from_credentials(
    id: &str,
    secret: &str,
    region: Option<String>,
) -> SdkConfig {
    let credentials_provider = Credentials::new(id, secret, None, None, "manual");
    aws_config::from_env()
        .region(get_region_provider(region))
        .credentials_provider(credentials_provider)
        .load()
        .await
}

#[inline]
/// Get AWS region from optional argument or fallback to default.
fn get_region_provider(region: Option<String>) -> RegionProviderChain {
    RegionProviderChain::first_try(region.map(Region::new)).or_default_provider()
}

#[cfg(test)]
mod test_object_names {
    use super::*;

    #[test]
    fn names_the_three_objects_of_a_secret() {
        let keys = S3DataKeys::new("prefix/secret");
        assert_eq!(
            keys.as_array(),
            [
                "prefix/secret.key",
                "prefix/secret.aesgcm.encrypted",
                "prefix/secret.meta"
            ]
        );
    }

    #[test]
    fn builds_object_identifiers_for_every_object() {
        let identifiers = S3DataKeys::new("secret").to_object_identifiers().unwrap();
        let keys: Vec<&str> = identifiers.iter().map(ObjectIdentifier::key).collect();
        assert_eq!(
            keys,
            ["secret.key", "secret.aesgcm.encrypted", "secret.meta"]
        );
    }

    #[test]
    fn reads_environment_variables() {
        assert!(get_env_variable("PATH").is_some_and(|path| !path.is_empty()));
        assert_eq!(
            get_env_variable("NITOR_VAULT_TEST_VARIABLE_THAT_IS_NEVER_SET"),
            None
        );
    }
}

#[cfg(test)]
mod test_delete_objects_errors {
    use super::*;

    fn s3_error(key: &str, code: &str) -> S3Error {
        S3Error::builder()
            .key(key)
            .code(code)
            .message("message that is not reported")
            .build()
    }

    #[test]
    fn accepts_an_empty_error_list() {
        assert!(check_delete_objects_errors(&[]).is_ok());
    }

    #[test]
    fn marks_missing_key_and_code_as_unknown() {
        let errors = [S3Error::builder().build()];
        assert_eq!(
            check_delete_objects_errors(&errors)
                .unwrap_err()
                .to_string(),
            "S3 failed to delete objects: unknown (unknown)"
        );
    }

    #[test]
    fn names_every_failed_key_and_code() {
        let errors = [
            s3_error("secret.key", "AccessDenied"),
            s3_error("secret.meta", "InternalError"),
        ];
        let error = check_delete_objects_errors(&errors).unwrap_err();
        assert!(matches!(
            error,
            VaultError::S3DeleteObjectsPartialError { .. }
        ));
        assert_eq!(
            error.to_string(),
            "S3 failed to delete objects: secret.key (AccessDenied), secret.meta (InternalError)"
        );
    }
}

#[cfg(test)]
mod test_aws_config {
    use aws_sdk_sts::config::ProvideCredentials;

    use super::*;

    #[tokio::test]
    async fn uses_the_given_id_and_secret_as_credentials() {
        let config = resolve_aws_config_from_args(
            Some("eu-west-1".to_string()),
            None,
            Some("AKIDEXAMPLE".to_string()),
            Some("example-secret-access-key".to_string()),
        )
        .await;

        let credentials = config
            .credentials_provider()
            .expect("config should have a credentials provider")
            .provide_credentials()
            .await
            .expect("static credentials should resolve");
        assert_eq!(credentials.access_key_id(), "AKIDEXAMPLE");
        assert_eq!(credentials.secret_access_key(), "example-secret-access-key");
        assert_eq!(config.region(), Some(&Region::new("eu-west-1")));
    }
}

#[cfg(test)]
mod test_vault_config_debug {
    use super::VaultConfig;

    #[test]
    fn debug_redacts_the_iam_secret() {
        let config = VaultConfig {
            vault_stack: Some("my-stack".to_string()),
            region: Some("eu-west-1".to_string()),
            iam_id: Some("AKIDEXAMPLE".to_string()),
            iam_secret: Some("s3cr3t-value".to_string()),
            ..VaultConfig::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("s3cr3t-value"));
        assert!(debug.contains("iam_secret: Some(\"<redacted>\")"));
        assert!(debug.contains("vault_stack: Some(\"my-stack\")"));
        assert!(debug.contains("region: Some(\"eu-west-1\")"));
        assert!(debug.contains("iam_id: Some(\"AKIDEXAMPLE\")"));
    }

    #[test]
    fn debug_shows_a_missing_iam_secret() {
        let debug = format!("{:?}", VaultConfig::default());
        assert!(debug.contains("iam_secret: None"));
    }
}
