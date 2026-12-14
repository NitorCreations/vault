//! Python bindings for the `nitor_vault` Rust library.
//!
//! Exposes the vault operations as the `n_vault.nitor_vault_rs` extension module through `PyO3`,
//! running the async Rust API on a shared Tokio runtime.

use std::borrow::Cow;
use std::fmt;
use std::sync::LazyLock;

use pyo3::prelude::*;
use pyo3::types::PyDict;
use tokio::runtime::Runtime;

use nitor_vault::VaultConfig as RustVaultConfig;
use nitor_vault::cloudformation::CloudFormationStackData;
use nitor_vault::errors::VaultError;
use nitor_vault::{CreateStackResult, UpdateStackResult, Value, Vault};

/// Tokio runtime shared by every exported function to drive the async Rust vault API.
#[expect(
    clippy::expect_used,
    reason = "the extension cannot do anything without an async runtime"
)]
static RUNTIME: LazyLock<Runtime> =
    LazyLock::new(|| Runtime::new().expect("Failed to start async runtime."));

/// Placeholder that debug output prints in place of the IAM secret key.
const REDACTED: &str = "<redacted>";

/// Optional parameters for a `Vault` instance.
///
/// `Debug` shows whether `iam_secret` is set but never its value.
#[pyclass(from_py_object)]
#[derive(Default, Clone)]
pub struct VaultConfig {
    #[pyo3(get, set)]
    pub vault_stack: Option<String>,
    #[pyo3(get, set)]
    pub region: Option<String>,
    #[pyo3(get, set)]
    pub bucket: Option<String>,
    #[pyo3(get, set)]
    pub key: Option<String>,
    #[pyo3(get, set)]
    pub prefix: Option<String>,
    #[pyo3(get, set)]
    pub profile: Option<String>,
    #[pyo3(get, set)]
    pub iam_id: Option<String>,
    #[pyo3(get, set)]
    pub iam_secret: Option<String>,
}

#[pymethods]
impl VaultConfig {
    #[new]
    #[must_use]
    #[pyo3(signature = (vault_stack=None, region=None, bucket=None, key=None, prefix=None, profile=None, iam_id=None, iam_secret=None))]
    pub const fn new(
        vault_stack: Option<String>,
        region: Option<String>,
        bucket: Option<String>,
        key: Option<String>,
        prefix: Option<String>,
        profile: Option<String>,
        iam_id: Option<String>,
        iam_secret: Option<String>,
    ) -> Self {
        Self {
            vault_stack,
            region,
            bucket,
            key,
            prefix,
            profile,
            iam_id,
            iam_secret,
        }
    }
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

impl From<VaultConfig> for RustVaultConfig {
    fn from(config: VaultConfig) -> Self {
        Self {
            vault_stack: config.vault_stack,
            region: config.region,
            bucket: config.bucket,
            key: config.key,
            prefix: config.prefix,
            profile: config.profile,
            iam_id: config.iam_id,
            iam_secret: config.iam_secret,
        }
    }
}

/// Delete data in S3 for a given key name.
#[pyfunction()]
fn delete(name: &str, config: VaultConfig) -> PyResult<()> {
    RUNTIME.block_on(async {
        Ok(Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .delete(name)
            .await
            .map_err(vault_error_to_anyhow)?)
    })
}

/// Delete data for multiple keys.
#[pyfunction()]
#[expect(
    clippy::needless_pass_by_value,
    reason = "PyO3 extracts Python arguments as owned values"
)]
fn delete_many(names: Vec<String>, config: VaultConfig) -> PyResult<()> {
    RUNTIME.block_on(async {
        Ok(Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .delete_many(&names)
            .await
            .map_err(vault_error_to_anyhow)?)
    })
}

/// Decrypt data with KMS.
#[pyfunction()]
fn direct_decrypt(data: &'_ [u8], config: VaultConfig) -> PyResult<Cow<'_, [u8]>> {
    // Returns Cow<[u8]> instead of Vec since that will get mapped to bytes for the Python side
    // https://pyo3.rs/main/conversions/tables#returning-rust-values-to-python
    RUNTIME.block_on(async {
        let result = Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .direct_decrypt(data)
            .await
            .map_err(vault_error_to_anyhow)?;

        Ok(result.into())
    })
}

/// Encrypt data with KMS.
#[pyfunction()]
fn direct_encrypt(data: &'_ [u8], config: VaultConfig) -> PyResult<Cow<'_, [u8]>> {
    RUNTIME.block_on(async {
        let result = Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .direct_encrypt(data)
            .await
            .map_err(vault_error_to_anyhow)?;

        Ok(result.into())
    })
}

/// Check if the given key name already exists in the S3 bucket.
///
/// Returns True if the key exists, False otherwise.
#[pyfunction()]
fn exists(name: &str, config: VaultConfig) -> PyResult<bool> {
    RUNTIME.block_on(async {
        let result: bool = Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .exists(name)
            .await
            .map_err(vault_error_to_anyhow)?;

        Ok(result)
    })
}

/// Initialize new Vault stack.
#[pyfunction()]
fn init(config: VaultConfig) -> PyResult<Py<PyDict>> {
    let result = RUNTIME.block_on(async {
        Vault::init(
            config.vault_stack,
            config.region,
            config.bucket,
            config.profile,
            config.iam_id,
            config.iam_secret,
        )
        .await
        .map_err(vault_error_to_anyhow)
    })?;
    Python::attach(|py| match result {
        CreateStackResult::Exists { data } => {
            let dict = stack_data_to_pydict(py, data, "EXISTS")?;
            Ok(dict.into())
        }
        CreateStackResult::ExistsWithFailedState { data } => {
            let dict = stack_data_to_pydict(py, data, "EXISTS_WITH_FAILED_STATE")?;
            Ok(dict.into())
        }
        CreateStackResult::Created {
            stack_name,
            stack_id,
            region,
        } => {
            let dict = PyDict::new(py);
            dict.set_item("result", "CREATED".to_string())?;
            dict.set_item("stack_name", stack_name)?;
            dict.set_item("stack_id", stack_id)?;
            dict.set_item("region", region.to_string())?;
            Ok(dict.into())
        }
    })
}

/// Get all available secrets.
///
/// Returns a list of key names.
#[pyfunction()]
fn list_all(config: VaultConfig) -> PyResult<Vec<String>> {
    RUNTIME.block_on(async {
        let result = Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .all()
            .await
            .map_err(vault_error_to_anyhow)?;

        Ok(result)
    })
}

/// Lookup value for a given key name.
///
/// Returns raw bytes.
#[pyfunction()]
fn lookup(name: &'_ str, config: VaultConfig) -> PyResult<Cow<'_, [u8]>> {
    RUNTIME.block_on(async {
        let result: Value = Box::pin(
            Vault::from_config(config.into())
                .await
                .map_err(vault_error_to_anyhow)?
                .lookup(name),
        )
        .await
        .map_err(vault_error_to_anyhow)?;

        Ok(Cow::Owned(result.to_bytes()))
    })
}

/// Run Vault CLI with given args.
#[pyfunction]
fn run(args: Vec<String>) -> PyResult<()> {
    RUNTIME.block_on(async {
        nitor_vault::run_cli_with_args(args).await?;
        Ok(())
    })
}

/// Get vault Cloudformation stack status.
#[pyfunction()]
fn stack_status(config: VaultConfig) -> PyResult<Py<PyDict>> {
    let data = RUNTIME.block_on(async {
        Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .stack_status()
            .await
            .map_err(vault_error_to_anyhow)
    })?;

    Python::attach(|py| {
        let dict = stack_data_to_pydict(py, data, "SUCCESS")?;
        Ok(dict.into())
    })
}

/// Store encrypted value with the given key name in S3.
#[pyfunction()]
fn store(name: &str, value: &[u8], config: VaultConfig) -> PyResult<()> {
    RUNTIME.block_on(async {
        Ok(Box::pin(
            Vault::from_config(config.into())
                .await
                .map_err(vault_error_to_anyhow)?
                .store(name, value),
        )
        .await
        .map_err(vault_error_to_anyhow)?)
    })
}

/// Update the vault Cloudformation stack with the current template.
#[pyfunction()]
fn update(config: VaultConfig) -> PyResult<Py<PyDict>> {
    let result = RUNTIME.block_on(async {
        Vault::from_config(config.into())
            .await
            .map_err(vault_error_to_anyhow)?
            .update_stack()
            .await
            .map_err(vault_error_to_anyhow)
    })?;
    Python::attach(|py| match result {
        UpdateStackResult::UpToDate { data } => {
            let dict = stack_data_to_pydict(py, data, "UP_TO_DATE")?;
            Ok(dict.into())
        }
        UpdateStackResult::Updated {
            stack_id,
            previous_version,
            new_version,
        } => {
            let dict = PyDict::new(py);
            dict.set_item("result", "UPDATED".to_string())?;
            dict.set_item("stack_id", stack_id)?;
            dict.set_item("previous_version", previous_version)?;
            dict.set_item("new_version", new_version)?;
            Ok(dict.into())
        }
    })
}

#[pymodule]
#[pyo3(name = "nitor_vault_rs")]
fn nitor_vault_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<VaultConfig>()?;
    m.add_function(wrap_pyfunction!(delete, m)?)?;
    m.add_function(wrap_pyfunction!(delete_many, m)?)?;
    m.add_function(wrap_pyfunction!(direct_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(direct_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(exists, m)?)?;
    m.add_function(wrap_pyfunction!(init, m)?)?;
    m.add_function(wrap_pyfunction!(list_all, m)?)?;
    m.add_function(wrap_pyfunction!(lookup, m)?)?;
    m.add_function(wrap_pyfunction!(run, m)?)?;
    m.add_function(wrap_pyfunction!(stack_status, m)?)?;
    m.add_function(wrap_pyfunction!(store, m)?)?;
    m.add_function(wrap_pyfunction!(update, m)?)?;
    Ok(())
}

/// Convert `VaultError` to `anyhow::Error`
#[inline]
fn vault_error_to_anyhow(err: VaultError) -> anyhow::Error {
    err.into()
}

/// Convert `CloudFormationStackData` to a Python dictionary.
// Lifetime annotations are required due to `&str` usage,
// could be left out if passing a `String` for the result message.
#[inline]
fn stack_data_to_pydict<'a>(
    py: Python<'a>,
    data: CloudFormationStackData,
    result: &'a str,
) -> PyResult<Bound<'a, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("result", result.to_string())?;
    dict.set_item("bucket", data.bucket_name)?;
    dict.set_item("key", data.key_arn)?;
    dict.set_item("status", data.status.map(|status| status.to_string()))?;
    dict.set_item("status_reason", data.status_reason)?;
    dict.set_item("version", data.version)?;
    Ok(dict)
}

#[cfg(test)]
mod test_vault_config_debug {
    use super::VaultConfig;

    #[test]
    fn debug_redacts_the_iam_secret() {
        let config = VaultConfig {
            bucket: Some("my-bucket".to_string()),
            iam_id: Some("AKIDEXAMPLE".to_string()),
            iam_secret: Some("s3cr3t-value".to_string()),
            ..VaultConfig::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("s3cr3t-value"));
        assert!(debug.contains("iam_secret: Some(\"<redacted>\")"));
        assert!(debug.contains("bucket: Some(\"my-bucket\")"));
        assert!(debug.contains("iam_id: Some(\"AKIDEXAMPLE\")"));
    }

    #[test]
    fn debug_shows_a_missing_iam_secret() {
        let debug = format!("{:?}", VaultConfig::default());
        assert!(debug.contains("iam_secret: None"));
    }
}
