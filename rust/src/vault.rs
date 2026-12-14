//! Vault implementation
//!

use std::fmt;

use aws_config::Region;
use aws_sdk_cloudformation::Client as CloudFormationClient;
use aws_sdk_cloudformation::types::{Capability, Parameter, StackStatus};
use aws_sdk_kms::Client as KmsClient;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::DataKeySpec;
use aws_sdk_s3::Client as S3Client;
use aws_sdk_s3::operation::put_object::PutObjectOutput;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::Delete;
use aws_sdk_sts::Client as stsClient;
use zeroize::Zeroizing;

use crate::cloudformation::{CloudFormationParams, CloudFormationStackData};
use crate::crypto::EncryptedValue;
use crate::errors::VaultError;
use crate::template::{VAULT_STACK_VERSION, template};
use crate::value::Value;
use crate::{
    CreateStackResult, S3DataKeys, UpdateStackResult, VaultConfig, check_delete_objects_errors,
};
use crate::{cloudformation, crypto};

/// Vault implementation that initializes a vault instance and handles all the vault operations.
#[derive(Debug)]
pub struct Vault {
    /// AWS region to use with Vault.
    /// Will fall back to default provider if nothing is specified.
    pub region: Region,
    /// Prefix for key name
    pub prefix: String,
    /// `CloudFormation` parameters for vault stack
    pub cloudformation_params: CloudFormationParams,
    cf: CloudFormationClient,
    kms: KmsClient,
    s3: S3Client,
}

/// Encrypted secret and the KMS encrypted data key needed to decrypt it.
#[derive(Debug)]
struct EncryptedData {
    /// Data key encrypted with the vault KMS key.
    data_key: Vec<u8>,
    /// AES-GCM ciphertext and metadata.
    value: EncryptedValue,
}

impl Vault {
    /// Construct Vault for an existing vault stack with defaults.
    ///
    /// This will try reading environment variables for the config values,
    /// and otherwise fall back to current AWS config and/or retrieve config values from the
    /// Cloudformation stack description.
    ///
    // The Default trait can't be implemented for Vault since initializing it can fail.
    pub async fn default() -> Result<Self, VaultError> {
        Self::new(None, None, None, None, None, None, None, None).await
    }

    /// Construct Vault for an existing vault stack with optional arguments.
    ///
    /// This will try reading environment variables for the config values that are `None`.
    pub async fn new(
        vault_stack: Option<String>,
        region: Option<String>,
        bucket: Option<String>,
        key: Option<String>,
        prefix: Option<String>,
        profile: Option<String>,
        iam_id: Option<String>,
        iam_secret: Option<String>,
    ) -> Result<Self, VaultError> {
        let config = crate::resolve_aws_config_from_args(region, profile, iam_id, iam_secret).await;
        let region = config
            .region()
            .map(ToOwned::to_owned)
            .ok_or_else(|| VaultError::NoRegionError)?;

        // Check env variables directly in case the library is not used through the CLI.
        // These are also handled in the CLI, so they are documented in the CLI help.
        let stack_name = vault_stack
            .or_else(|| crate::get_env_variable("VAULT_STACK"))
            .unwrap_or_else(|| "vault".to_string());
        let bucket = bucket.or_else(|| crate::get_env_variable("VAULT_BUCKET"));
        let key = key.or_else(|| crate::get_env_variable("VAULT_KEY"));
        let prefix = crate::normalize_prefix(
            prefix
                .or_else(|| crate::get_env_variable("VAULT_PREFIX"))
                .unwrap_or_default(),
        );

        let cf_client = CloudFormationClient::new(&config);
        let cloudformation_params = if let (Some(bucket), Some(key)) = (bucket, key) {
            CloudFormationParams::new(bucket, Some(key), stack_name)
        } else {
            CloudFormationParams::from_stack(&cf_client, stack_name).await?
        };

        Ok(Self {
            region,
            prefix,
            cloudformation_params,
            cf: cf_client,
            kms: KmsClient::new(&config),
            s3: S3Client::new(&config),
        })
    }

    /// Construct Vault for an existing vault stack from given `VaultConfig`.
    pub async fn from_config(config: VaultConfig) -> Result<Self, VaultError> {
        Self::new(
            config.vault_stack,
            config.region,
            config.bucket,
            config.key,
            config.prefix,
            config.profile,
            config.iam_id,
            config.iam_secret,
        )
        .await
    }

    /// Initialize new Vault stack.
    ///
    /// This will create all required resources in AWS,
    /// after which the Vault can be used to store and lookup values.
    ///
    /// Returns a `CreateStackResult` with relevant data whether a new vault stack was initialized,
    /// or it already exists.
    pub async fn init(
        vault_stack: Option<String>,
        region: Option<String>,
        bucket: Option<String>,
        profile: Option<String>,
        iam_id: Option<String>,
        iam_secret: Option<String>,
    ) -> Result<CreateStackResult, VaultError> {
        let config = crate::resolve_aws_config_from_args(region, profile, iam_id, iam_secret).await;
        let region = config
            .region()
            .map(ToOwned::to_owned)
            .ok_or_else(|| VaultError::NoRegionError)?;

        // Check env variables directly in case the library is not used through the CLI.
        // These are also handled in the CLI, so they are documented in the CLI help.
        let stack_name = vault_stack
            .or_else(|| crate::get_env_variable("VAULT_STACK"))
            .unwrap_or_else(|| "vault".to_string());

        let bucket = bucket
            .or_else(|| crate::get_env_variable("VAULT_BUCKET"))
            .unwrap_or({
                let sts_client = stsClient::new(&config);
                let identity = sts_client
                    .get_caller_identity()
                    .send()
                    .await
                    .map_err(VaultError::from)?;
                if let Some(account_id) = identity.account() {
                    format!("{stack_name}-{region}-{account_id}")
                } else {
                    return Err(VaultError::MissingAccountIdError);
                }
            });

        let cf_client = CloudFormationClient::new(&config);

        if let Ok(data) = cloudformation::get_stack_data(&cf_client, &stack_name).await {
            return if let Some(ref status) = data.status {
                match status {
                    // Stack might exist but not be in a usable state.
                    StackStatus::CreateFailed
                    | StackStatus::RollbackFailed
                    | StackStatus::DeleteFailed
                    | StackStatus::DeleteInProgress
                    | StackStatus::DeleteComplete => {
                        Ok(CreateStackResult::ExistsWithFailedState { data })
                    }
                    _ => Ok(CreateStackResult::Exists { data }),
                }
            } else {
                Err(VaultError::MissingStackStatusError)
            };
        }

        let parameters = Parameter::builder()
            .parameter_key("paramBucketName")
            .parameter_value(bucket)
            .build();

        let response = cf_client
            .create_stack()
            .stack_name(&stack_name)
            .template_body(template())
            .parameters(parameters)
            .capabilities(Capability::CapabilityIam)
            .send()
            .await
            .map_err(VaultError::from)?;

        let stack_id = response.stack_id.ok_or(VaultError::MissingStackIdError)?;

        Ok(CreateStackResult::Created {
            stack_name,
            stack_id,
            region,
        })
    }

    /// Update the vault Cloudformation stack with the current template.
    ///
    /// Returns an `UpdateStackResult` enum that indicates if the vault was updated,
    /// or is already up to date.
    pub async fn update_stack(&self) -> Result<UpdateStackResult, VaultError> {
        let stack_name = &self.cloudformation_params.stack_name;
        let stack_data = cloudformation::get_stack_data(&self.cf, stack_name).await?;
        let deployed_version = stack_data
            .version
            .map_or_else(|| Err(VaultError::StackVersionNotFoundError), Ok)?;

        if deployed_version < VAULT_STACK_VERSION {
            let parameter = Parameter::builder()
                .parameter_key("paramBucketName")
                .use_previous_value(true)
                .build();

            let response = self
                .cf
                .update_stack()
                .stack_name(stack_name)
                .template_body(template())
                .parameters(parameter)
                .capabilities(Capability::CapabilityIam)
                .capabilities(Capability::CapabilityNamedIam)
                .send()
                .await?;

            let stack_id = response.stack_id.ok_or(VaultError::MissingStackIdError)?;
            Ok(UpdateStackResult::Updated {
                stack_id,
                previous_version: deployed_version,
                new_version: VAULT_STACK_VERSION,
            })
        } else {
            Ok(UpdateStackResult::UpToDate { data: stack_data })
        }
    }

    /// Get Cloudformation vault stack status.
    pub async fn stack_status(&self) -> Result<CloudFormationStackData, VaultError> {
        cloudformation::get_stack_data(&self.cf, &self.cloudformation_params.stack_name).await
    }

    /// Get all available secrets.
    ///
    /// Returns a list of key names.
    pub async fn all(&self) -> Result<Vec<String>, VaultError> {
        let output = self
            .s3
            .list_objects_v2()
            .bucket(&self.cloudformation_params.bucket_name)
            .send()
            .await?;

        Ok(output
            .contents()
            .iter()
            .filter_map(|object| {
                object
                    .key()
                    .and_then(crate::secret_name_from_object_key)
                    .map(ToOwned::to_owned)
            })
            .collect::<Vec<_>>())
    }

    /// Get Cloudformation parameters.
    #[must_use]
    pub fn stack_info(&self) -> CloudFormationParams {
        self.cloudformation_params.clone()
    }

    /// Check if the given key name already exists in the S3 bucket.
    ///
    /// Returns `true` if the key exists, `false` otherwise.
    pub async fn exists(&self, name: &str) -> Result<bool, VaultError> {
        let name = self.full_key_name(name);
        match self
            .s3
            .head_object()
            .bucket(self.cloudformation_params.bucket_name.clone())
            .key(S3DataKeys::new(&name).key)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(e) => {
                let service_error = e.into_service_error();
                if service_error.is_not_found() {
                    // The object does not exist
                    Ok(false)
                } else {
                    // Propagate other errors like networking or permissions
                    Err(VaultError::S3HeadObjectError(service_error))
                }
            }
        }
    }

    /// Store encrypted data with given key name in S3.
    ///
    /// Writes the data key, ciphertext, and metadata objects concurrently and waits for all three.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault has no KMS key, generating the data key or encrypting fails,
    /// or any of the three S3 writes fails.
    /// When only some of the writes fail, returns [`VaultError::StoreIncompleteError`]
    /// with the first failure as its source,
    /// since the secret may then mix new and old objects and fail to decrypt.
    pub async fn store(&self, name: &str, data: &[u8]) -> Result<(), VaultError> {
        let key = &self.full_key_name(name);
        let EncryptedData {
            data_key,
            value: EncryptedValue { ciphertext, meta },
        } = self.encrypt(key, data).await?;

        let keys = S3DataKeys::new(key);

        let put_cipher = self.put_s3_object(keys.cipher, ByteStream::from(ciphertext));
        let put_key = self.put_s3_object(keys.key, ByteStream::from(data_key));
        let put_meta = self.put_s3_object(keys.meta, ByteStream::from(meta.into_bytes()));

        let results = tokio::join!(put_cipher, put_key, put_meta);

        combine_put_results(key, results.into())
    }

    /// Delete data in S3 for given key name.
    ///
    /// # Errors
    ///
    /// Returns an error if the secret does not exist, the `DeleteObjects` request fails,
    /// or S3 reports that it failed to delete any of the secret's objects.
    pub async fn delete(&self, name: &str) -> Result<(), VaultError> {
        if !self.exists(name).await? {
            return Err(VaultError::S3DeleteObjectKeyMissingError {
                name: name.to_string(),
            });
        }

        let key = &self.full_key_name(name);
        let identifiers = S3DataKeys::new(key).to_object_identifiers()?;
        let output = self
            .s3
            .delete_objects()
            .bucket(&self.cloudformation_params.bucket_name)
            .delete(Delete::builder().set_objects(Some(identifiers)).build()?)
            .send()
            .await?;

        check_delete_objects_errors(output.errors())
    }

    /// Delete data for multiple keys.
    pub async fn delete_many(&self, names: &[String]) -> Result<(), VaultError> {
        for name in names {
            self.delete(name).await?;
        }
        Ok(())
    }

    /// Return value for the given key name.
    /// If the data is valid UTF-8, it will be returned as a string.
    /// Otherwise, the raw bytes will be returned.
    pub async fn lookup(&self, name: &str) -> Result<Value, VaultError> {
        let key = &self.full_key_name(name);
        let keys = S3DataKeys::new(key);

        let data_key = self.get_s3_object(keys.key).await?;

        let cipher_text = self.get_s3_object(keys.cipher);
        let meta_add = self.get_s3_object(keys.meta);

        match tokio::try_join!(cipher_text, meta_add) {
            Ok((cipher_text, meta_add)) => {
                self.lookup_aesgcm_data(key, &data_key, &cipher_text, &meta_add)
                    .await
            }
            Err(err) => {
                if matches!(err, VaultError::KeyDoesNotExistError) {
                    // Data key exists but other AES-GCM files do not:
                    // This secret has been encrypted with the old deprecated method
                    Err(VaultError::DeprecatedEncryptionError)
                } else {
                    Err(err)
                }
            }
        }
    }

    /// Decrypt the data key with KMS and use it to decrypt the AES-GCM ciphertext
    /// of the secret with the given full name.
    ///
    /// The plaintext data key is wiped when it is dropped.
    async fn lookup_aesgcm_data(
        &self,
        full_name: &str,
        data_key: &[u8],
        cipher_text: &[u8],
        meta: &[u8],
    ) -> Result<Value, VaultError> {
        let plaintext_key = Zeroizing::new(self.direct_decrypt(data_key).await?);
        crypto::decrypt(&plaintext_key, cipher_text, meta, full_name)
    }

    /// Decrypt data with KMS.
    ///
    /// When the vault key ARN is known, it is passed as the KMS key ID,
    /// so KMS only decrypts data that was encrypted under the vault key.
    /// The plaintext is moved out of the KMS response without a copy,
    /// so the caller is responsible for wiping it.
    ///
    /// # Errors
    ///
    /// Returns an error if the KMS request fails or the response has no plaintext.
    pub async fn direct_decrypt(&self, encrypted_data: &[u8]) -> Result<Vec<u8>, VaultError> {
        self.kms
            .decrypt()
            .set_key_id(self.cloudformation_params.key_arn.clone())
            .ciphertext_blob(Blob::new(encrypted_data))
            .send()
            .await?
            .plaintext
            .map(Blob::into_inner)
            .ok_or(VaultError::KmsDataKeyPlainTextMissingError)
    }

    /// Encrypt data with KMS.
    pub async fn direct_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let key = self
            .cloudformation_params
            .key_arn
            .as_ref()
            .ok_or(VaultError::KeyArnMissingError)?;

        let response = self
            .kms
            .encrypt()
            .key_id(key)
            .plaintext(Blob::new(data))
            .send()
            .await
            .map_err(VaultError::from)?;

        let ciphertext = response
            .ciphertext_blob
            .ok_or(VaultError::CiphertextEncryptionError)?
            .into_inner();

        Ok(ciphertext)
    }

    /// Get S3 Object data for given key as a vec of bytes.
    async fn get_s3_object(&self, key: String) -> Result<Vec<u8>, VaultError> {
        let response = self
            .s3
            .get_object()
            .bucket(self.cloudformation_params.bucket_name.clone())
            .key(&key)
            .send()
            .await
            .map_err(|err| {
                if let Some(service_error) = err.as_service_error() {
                    if service_error.is_no_such_key() {
                        VaultError::KeyDoesNotExistError
                    } else {
                        VaultError::S3GetObjectError(Box::new(err))
                    }
                } else {
                    VaultError::S3GetObjectError(Box::new(err))
                }
            })?;

        let body = response
            .body
            .collect()
            .await
            .map_err(|_| VaultError::S3GetObjectBodyError)?;

        Ok(body.to_vec())
    }

    /// Generate a new KMS data key and encrypt the data with it,
    /// recording the full secret name in the metadata.
    ///
    /// The plaintext data key is moved out of the KMS response and wiped when it is dropped.
    /// This is best effort, since copies made inside the AWS SDK are not wiped.
    async fn encrypt(&self, full_name: &str, data: &[u8]) -> Result<EncryptedData, VaultError> {
        let key = self
            .cloudformation_params
            .key_arn
            .clone()
            .ok_or(VaultError::KeyArnMissingError)?;

        let mut key_dict = self
            .kms
            .generate_data_key()
            .key_id(key)
            .key_spec(DataKeySpec::Aes256)
            .send()
            .await?;

        let plaintext = Zeroizing::new(
            key_dict
                .plaintext
                .take()
                .ok_or(VaultError::KmsDataKeyPlainTextMissingError)?
                .into_inner(),
        );

        let value = crypto::encrypt(&plaintext, crypto::random_nonce(), full_name, data)?;

        let data_key = key_dict
            .ciphertext_blob()
            .ok_or(VaultError::CiphertextEncryptionError)?
            .to_owned()
            .into_inner();

        Ok(EncryptedData { data_key, value })
    }

    /// Send PUT request with the given byte data.
    async fn put_s3_object(
        &self,
        key: String,
        body: ByteStream,
    ) -> Result<PutObjectOutput, VaultError> {
        Ok(self
            .s3
            .put_object()
            .bucket(&self.cloudformation_params.bucket_name)
            .key(key)
            .acl(aws_sdk_s3::types::ObjectCannedAcl::Private)
            .body(body)
            .send()
            .await?)
    }

    /// Add prefix to key if prefix has been specified.
    #[inline]
    fn full_key_name(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            name.to_string()
        } else {
            format!("{}{}", self.prefix, name)
        }
    }
}

impl fmt::Display for Vault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "region: {}\n{}", self.region, self.cloudformation_params)?;
        if !self.prefix.is_empty() {
            write!(f, "\nprefix: {}", self.prefix)?;
        }
        Ok(())
    }
}

/// Combine the results of writing the objects of the secret with the given full name.
///
/// Returns the first failure as is when every write failed,
/// and wraps it in [`VaultError::StoreIncompleteError`] when some writes succeeded,
/// because the secret is then left with a mix of new and old objects.
fn combine_put_results<T>(
    full_name: &str,
    results: [Result<T, VaultError>; 3],
) -> Result<(), VaultError> {
    let mut any_succeeded = false;
    let mut first_error = None;
    for result in results {
        match result {
            Ok(_) => any_succeeded = true,
            Err(error) => first_error = first_error.or(Some(error)),
        }
    }
    match first_error {
        None => Ok(()),
        Some(source) if any_succeeded => Err(VaultError::StoreIncompleteError {
            name: full_name.to_owned(),
            source: Box::new(source),
        }),
        Some(source) => Err(source),
    }
}

#[cfg(test)]
mod test_support {
    use aws_config::{BehaviorVersion, SdkConfig};
    use aws_sdk_kms::config::{Credentials, HttpClient, SharedCredentialsProvider};

    use super::*;

    /// Region for the test clients.
    const TEST_REGION: &str = "eu-west-1";
    /// Vault bucket name used in the tests.
    pub(super) const TEST_BUCKET: &str = "vault-test-bucket";
    /// Vault stack name used in the tests.
    pub(super) const TEST_STACK: &str = "vault";

    /// Build a `Vault` whose AWS clients send every request to the given HTTP client.
    ///
    /// The clients use a fixed region and static fake credentials,
    /// so the tests neither read real credentials nor reach the network.
    pub(super) fn test_vault(
        http_client: impl HttpClient + 'static,
        cloudformation_params: CloudFormationParams,
    ) -> Vault {
        let region = Region::new(TEST_REGION);
        let credentials =
            Credentials::new("AKIDEXAMPLE", "test-secret-key", None, None, "vault-test");
        let config = SdkConfig::builder()
            .region(region.clone())
            .credentials_provider(SharedCredentialsProvider::new(credentials))
            .behavior_version(BehaviorVersion::latest())
            .http_client(http_client)
            .build();
        Vault {
            region,
            prefix: String::new(),
            cloudformation_params,
            cf: CloudFormationClient::new(&config),
            kms: KmsClient::new(&config),
            s3: S3Client::new(&config),
        }
    }
}

#[cfg(test)]
mod test_vault_kms {
    use aws_smithy_http_client::test_util::capture_request;

    use super::test_support::{TEST_BUCKET, TEST_STACK, test_vault};
    use super::*;

    /// Vault KMS key ARN used in the tests.
    const TEST_KEY_ARN: &str =
        "arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000000";

    /// Return the `KeyId` field of a KMS request JSON body.
    fn key_id_from_body(body: &[u8]) -> Option<String> {
        let json: serde_json::Value =
            serde_json::from_slice(body).expect("request body should be JSON");
        json.get("KeyId")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    }

    #[tokio::test]
    async fn direct_decrypt_sends_vault_key_id() {
        let (http_client, request) = capture_request(None);
        let params = CloudFormationParams::new(
            TEST_BUCKET.to_string(),
            Some(TEST_KEY_ARN.to_string()),
            TEST_STACK.to_string(),
        );
        let vault = test_vault(http_client, params);

        // The captured response is an empty 200, so the call itself fails after sending the request.
        let _ = vault.direct_decrypt(b"encrypted data key").await;

        let request = request.expect_request();
        let body = request
            .body()
            .bytes()
            .expect("request body should be in memory");
        assert_eq!(key_id_from_body(body).as_deref(), Some(TEST_KEY_ARN));
    }

    #[tokio::test]
    async fn direct_decrypt_without_key_arn_sends_no_key_id() {
        let (http_client, request) = capture_request(None);
        let params =
            CloudFormationParams::new(TEST_BUCKET.to_string(), None, TEST_STACK.to_string());
        let vault = test_vault(http_client, params);

        let _ = vault.direct_decrypt(b"encrypted data key").await;

        let request = request.expect_request();
        let body = request
            .body()
            .bytes()
            .expect("request body should be in memory");
        assert_eq!(key_id_from_body(body), None);
    }
}

#[cfg(test)]
mod test_vault_delete {
    use aws_sdk_s3::config::http::{HttpRequest, HttpResponse};
    use aws_sdk_s3::primitives::SdkBody;
    use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};

    use super::test_support::{TEST_BUCKET, TEST_STACK, test_vault};
    use super::*;

    /// `DeleteObjects` response body that reports one deleted object and one failed object.
    const PARTIAL_DELETE_RESULT: &str = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
        "<Deleted><Key>secret.key</Key></Deleted>",
        "<Error><Key>secret.meta</Key><Code>AccessDenied</Code><Message>Access Denied</Message></Error>",
        "</DeleteResult>"
    );

    /// `DeleteObjects` response body that reports every object of the secret as deleted.
    const FULL_DELETE_RESULT: &str = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
        "<Deleted><Key>secret.key</Key></Deleted>",
        "<Deleted><Key>secret.aesgcm.encrypted</Key></Deleted>",
        "<Deleted><Key>secret.meta</Key></Deleted>",
        "</DeleteResult>"
    );

    /// Return a replayed exchange that answers any request with status 200 and the given body.
    fn ok_event(body: &'static str) -> ReplayEvent {
        ReplayEvent::new(
            HttpRequest::new(SdkBody::empty()),
            HttpResponse::new(200.try_into().unwrap(), SdkBody::from(body)),
        )
    }

    #[tokio::test]
    async fn delete_succeeds_when_s3_deletes_every_object() {
        let http_client = StaticReplayClient::new(vec![ok_event(""), ok_event(FULL_DELETE_RESULT)]);
        let params =
            CloudFormationParams::new(TEST_BUCKET.to_string(), None, TEST_STACK.to_string());
        let vault = test_vault(http_client.clone(), params);

        vault.delete("secret").await.unwrap();

        assert_eq!(http_client.actual_requests().count(), 2);
    }

    #[tokio::test]
    async fn delete_reports_objects_that_s3_failed_to_delete() {
        let http_client =
            StaticReplayClient::new(vec![ok_event(""), ok_event(PARTIAL_DELETE_RESULT)]);
        let params =
            CloudFormationParams::new(TEST_BUCKET.to_string(), None, TEST_STACK.to_string());
        let vault = test_vault(http_client.clone(), params);

        let error = vault.delete("secret").await.unwrap_err();

        assert!(matches!(
            error,
            VaultError::S3DeleteObjectsPartialError { .. }
        ));
        assert_eq!(
            error.to_string(),
            "S3 failed to delete objects: secret.meta (AccessDenied)"
        );
        assert_eq!(http_client.actual_requests().count(), 2);
    }
}

#[cfg(test)]
mod test_vault_store {
    use std::sync::{Arc, Mutex};

    use aws_sdk_s3::config::http::HttpResponse;
    use aws_sdk_s3::primitives::SdkBody;
    use aws_smithy_http_client::test_util::infallible_client_fn;

    use super::test_support::{TEST_BUCKET, TEST_STACK, test_vault};
    use super::*;

    /// Vault KMS key ARN used in the tests.
    const TEST_KEY_ARN: &str =
        "arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000000";

    /// KMS `GenerateDataKey` response with a 32 byte plaintext data key.
    const GENERATE_DATA_KEY_RESULT: &str = concat!(
        r#"{"CiphertextBlob":"ZW5jcnlwdGVkIGRhdGEga2V5","#,
        r#""KeyId":"arn:aws:kms:eu-west-1:123456789012:key/00000000-0000-0000-0000-000000000000","#,
        r#""Plaintext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}"#
    );

    /// S3 error response body that denies a `PutObject` request.
    const ACCESS_DENIED_RESULT: &str = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
    );

    /// Build a `Vault` whose KMS calls succeed and whose S3 PUTs fail for the object keys
    /// that end with one of the given suffixes.
    ///
    /// The responses depend only on the request, not on the order the concurrent PUTs arrive in.
    /// The returned list collects the path of every S3 request.
    fn vault_failing_puts(
        failing_suffixes: &'static [&'static str],
    ) -> (Vault, Arc<Mutex<Vec<String>>>) {
        let s3_paths = Arc::new(Mutex::new(Vec::new()));
        let recorded_paths = Arc::clone(&s3_paths);
        let http_client = infallible_client_fn(move |request| {
            let host = request.uri().host().unwrap_or_default().to_owned();
            let path = request.uri().path().to_owned();
            let (status, body) = if host.starts_with("kms.") {
                (200, GENERATE_DATA_KEY_RESULT)
            } else {
                let failed = failing_suffixes.iter().any(|suffix| path.ends_with(suffix));
                recorded_paths.lock().unwrap().push(path);
                if failed {
                    (403, ACCESS_DENIED_RESULT)
                } else {
                    (200, "")
                }
            };
            HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body))
                .try_into_http1x()
                .unwrap()
        });
        let params = CloudFormationParams::new(
            TEST_BUCKET.to_string(),
            Some(TEST_KEY_ARN.to_string()),
            TEST_STACK.to_string(),
        );
        (test_vault(http_client, params), s3_paths)
    }

    #[test]
    fn combine_put_results_accepts_all_successes() {
        assert!(combine_put_results("secret", [Ok(()), Ok(()), Ok(())]).is_ok());
    }

    #[test]
    fn combine_put_results_wraps_first_failure_after_a_success() {
        let error = combine_put_results(
            "prefix/secret",
            [
                Ok(()),
                Err(VaultError::S3NoContentsError),
                Err(VaultError::KeyDoesNotExistError),
            ],
        )
        .unwrap_err();

        let VaultError::StoreIncompleteError { name, source } = error else {
            panic!("expected StoreIncompleteError, got {error:?}");
        };
        assert_eq!(name, "prefix/secret");
        assert!(matches!(*source, VaultError::S3NoContentsError));
    }

    #[test]
    fn combine_put_results_returns_first_failure_when_all_fail() {
        let error = combine_put_results::<()>(
            "secret",
            [
                Err(VaultError::S3NoContentsError),
                Err(VaultError::KeyDoesNotExistError),
                Err(VaultError::NoRegionError),
            ],
        )
        .unwrap_err();

        assert!(matches!(error, VaultError::S3NoContentsError));
    }

    #[tokio::test]
    async fn store_writes_every_object() {
        let (vault, s3_paths) = vault_failing_puts(&[]);

        Box::pin(vault.store("secret", b"value")).await.unwrap();

        assert_eq!(s3_paths.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn store_reports_secret_left_incomplete_by_one_failed_put() {
        let (vault, s3_paths) = vault_failing_puts(&[".key"]);

        let error = Box::pin(vault.store("secret", b"value")).await.unwrap_err();

        let VaultError::StoreIncompleteError { name, source } = &error else {
            panic!("expected StoreIncompleteError, got {error:?}");
        };
        assert_eq!(name, "secret");
        assert!(matches!(**source, VaultError::S3PutObjectError(_)));
        assert!(!error.to_string().contains("value"));
        assert_eq!(s3_paths.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn store_returns_put_error_when_every_put_fails() {
        let (vault, s3_paths) = vault_failing_puts(&[".key", ".aesgcm.encrypted", ".meta"]);

        let error = Box::pin(vault.store("secret", b"value")).await.unwrap_err();

        assert!(matches!(error, VaultError::S3PutObjectError(_)));
        assert_eq!(s3_paths.lock().unwrap().len(), 3);
    }
}
