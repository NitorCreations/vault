//! Defines types and helper functions for AWS `CloudFormation`
//!

use std::fmt;

use aws_sdk_cloudformation::operation::describe_stacks::DescribeStacksOutput;
use aws_sdk_cloudformation::types::{Output, Stack, StackStatus, StackSummary};

use crate::errors::VaultError;

/// Stack output that holds the vault S3 bucket name.
const BUCKET_NAME_OUTPUT: &str = "vaultBucketName";
/// Stack output that holds the vault KMS key ARN.
const KEY_ARN_OUTPUT: &str = "kmsKeyArn";
/// Stack output that holds the deployed vault template version.
const STACK_VERSION_OUTPUT: &str = "vaultStackVersion";
/// Template description that identifies a vault stack, compared case-insensitively.
const VAULT_STACK_DESCRIPTION: &str = "nitor vault stack";
/// Default vault stack name, also used to identify stacks without the vault template description.
const DEFAULT_STACK_NAME: &str = "vault";

/// Parameter values for Cloudformation resources.
#[derive(Debug, Clone, Default)]
pub struct CloudFormationParams {
    pub bucket_name: String,
    pub key_arn: Option<String>,
    pub stack_name: String,
}

/// Cloudformation stack status information.
#[derive(Debug, Clone, Default)]
pub struct CloudFormationStackData {
    pub bucket_name: Option<String>,
    pub key_arn: Option<String>,
    pub version: Option<u32>,
    pub status: Option<StackStatus>,
    pub status_reason: Option<String>,
}

pub struct CloudFormationStackSummary {
    pub stack_name: Option<String>,
    pub stack_id: Option<String>,
    pub template_description: Option<String>,
    pub stack_status: Option<StackStatus>,
    pub stack_status_reason: Option<String>,
}

impl CloudFormationParams {
    /// Create `CloudFormationParams` from owned values.
    #[must_use]
    pub const fn new(bucket_name: String, key_arn: Option<String>, stack_name: String) -> Self {
        Self {
            bucket_name,
            key_arn,
            stack_name,
        }
    }

    /// Create `CloudFormationParams` from references.
    #[must_use]
    pub fn from(bucket_name: &str, key_arn: Option<&str>, stack_name: &str) -> Self {
        Self {
            bucket_name: bucket_name.to_owned(),
            key_arn: key_arn.map(std::borrow::ToOwned::to_owned),
            stack_name: stack_name.to_owned(),
        }
    }

    /// Get `CloudFormationParams` from Cloudformation describe stack output.
    pub async fn from_stack(
        client: &aws_sdk_cloudformation::Client,
        stack: String,
    ) -> Result<Self, VaultError> {
        let describe_stack_output = client
            .describe_stacks()
            .stack_name(stack.clone())
            .send()
            .await?;

        let stack_output = describe_stack_output
            .stacks()
            .first()
            .map(aws_sdk_cloudformation::types::Stack::outputs)
            .ok_or(VaultError::StackOutputsMissingError)?;

        let bucket_name = Self::parse_output_value_from_key(BUCKET_NAME_OUTPUT, stack_output)
            .ok_or(VaultError::BucketNameMissingError)?;

        let key_arn = Self::parse_output_value_from_key(KEY_ARN_OUTPUT, stack_output);

        Ok(Self::new(bucket_name, key_arn, stack))
    }

    fn parse_output_value_from_key(key: &str, output: &[Output]) -> Option<String> {
        output
            .iter()
            .find(|output| output.output_key() == Some(key))
            .map(|output| output.output_value().unwrap_or_default().to_owned())
    }
}

impl fmt::Display for CloudFormationParams {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "bucket: {}\nkey: {}\nstack: {}",
            self.bucket_name,
            self.key_arn.as_ref().map_or("None", |k| k),
            self.stack_name
        )
    }
}

impl CloudFormationStackData {
    /// Read the status and the vault outputs of a described stack.
    ///
    /// Unknown outputs are ignored, and a version output that is not a number is treated as missing.
    #[must_use]
    pub fn from_stack(stack: &Stack) -> Self {
        let mut data = Self {
            status: stack.stack_status.clone(),
            status_reason: stack.stack_status_reason.clone(),
            ..Self::default()
        };
        for output in stack.outputs() {
            let (Some(output_key), Some(output_value)) =
                (output.output_key(), output.output_value())
            else {
                continue;
            };
            match output_key {
                BUCKET_NAME_OUTPUT => data.bucket_name = Some(output_value.to_string()),
                KEY_ARN_OUTPUT => data.key_arn = Some(output_value.to_string()),
                STACK_VERSION_OUTPUT => {
                    if let Ok(version) = output_value.parse::<u32>() {
                        data.version = Some(version);
                    }
                }
                _ => {}
            }
        }
        data
    }
}

impl fmt::Display for CloudFormationStackData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "status: {}\nbucket: {}\nkey: {}\nversion: {}{}",
            self.status
                .as_ref()
                .map_or_else(|| "None".to_string(), std::string::ToString::to_string),
            self.bucket_name.as_deref().unwrap_or("None"),
            self.key_arn.as_deref().unwrap_or("None"),
            self.version
                .map_or_else(|| "None".to_string(), |v| v.to_string()),
            self.status_reason
                .as_ref()
                .map_or_else(String::new, |reason| format!("\nreason: {reason}"))
        )
    }
}

impl CloudFormationStackSummary {
    /// Create from AWS SDK `StackSummary`
    #[must_use]
    pub fn from_aws_stack_summary(stack: &StackSummary) -> Self {
        Self {
            stack_name: stack.stack_name().map(ToString::to_string),
            stack_id: stack.stack_id().map(ToString::to_string),
            template_description: stack.template_description().map(ToString::to_string),
            stack_status: stack.stack_status().cloned(),
            stack_status_reason: stack.stack_status_reason().map(ToString::to_string),
        }
    }
}

impl fmt::Display for CloudFormationStackSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "name: {}\nid: {}\ndescription: {}\nstatus: {}{}",
            self.stack_name.as_deref().unwrap_or("None"),
            self.stack_id.as_deref().unwrap_or("None"),
            self.template_description.as_deref().unwrap_or("None"),
            self.stack_status
                .as_ref()
                .map(|s| format!("{s:?}"))
                .as_deref()
                .unwrap_or("None"),
            self.stack_status_reason
                .as_ref()
                .map_or_else(String::new, |reason| format!("\nreason: {reason}"))
        )?;

        Ok(())
    }
}

/// Extract relevant information from Cloudformation stack outputs
pub async fn get_stack_data(
    cf_client: &aws_sdk_cloudformation::Client,
    stack_name: &str,
) -> Result<CloudFormationStackData, VaultError> {
    let stack_response = describe_stack(cf_client, stack_name).await?;

    let data = stack_response.stacks().first().map_or_else(
        CloudFormationStackData::default,
        CloudFormationStackData::from_stack,
    );

    Ok(data)
}

/// Get Cloudformation describe stack output
#[inline]
pub async fn describe_stack(
    cf_client: &aws_sdk_cloudformation::Client,
    stack_name: &str,
) -> Result<DescribeStacksOutput, VaultError> {
    cf_client
        .describe_stacks()
        .stack_name(stack_name)
        .send()
        .await
        .map_err(VaultError::from)
}

/// List all vault stacks
///
/// Stacks are identified by the description set by the Cloudformation template.
pub async fn list_stacks(
    cf_client: &aws_sdk_cloudformation::Client,
) -> Result<Vec<CloudFormationStackSummary>, VaultError> {
    let mut stacks = Vec::new();
    let mut next_token: Option<String> = None;

    loop {
        let response = cf_client
            .list_stacks()
            .set_next_token(next_token.clone())
            .send()
            .await?;

        stacks.extend(
            response
                .stack_summaries()
                .iter()
                .filter(|summary| is_active_vault_stack(summary))
                .map(CloudFormationStackSummary::from_aws_stack_summary),
        );

        next_token = response.next_token().map(ToString::to_string);
        if next_token.is_none() {
            break;
        }
    }

    Ok(stacks)
}

/// Return true for a vault stack that is not deleted or being deleted.
///
/// Vault stacks are identified by the template description,
/// or by the default stack name for stacks created from older templates.
fn is_active_vault_stack(summary: &StackSummary) -> bool {
    let active = summary.stack_status().is_some_and(|status| {
        *status != StackStatus::DeleteComplete && *status != StackStatus::DeleteInProgress
    });
    let vault_stack = summary
        .template_description()
        .is_some_and(|description| description.eq_ignore_ascii_case(VAULT_STACK_DESCRIPTION))
        || summary
            .stack_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(DEFAULT_STACK_NAME));
    active && vault_stack
}

#[cfg(test)]
mod test_stack_outputs {
    use super::*;

    fn output(key: &str, value: &str) -> Output {
        Output::builder()
            .output_key(key)
            .output_value(value)
            .build()
    }

    fn vault_outputs() -> Vec<Output> {
        vec![
            output("unrelated", "ignored"),
            output(BUCKET_NAME_OUTPUT, "vault-bucket"),
            output(KEY_ARN_OUTPUT, "arn:aws:kms:eu-west-1:123:key/abc"),
            output(STACK_VERSION_OUTPUT, "28"),
        ]
    }

    #[test]
    fn parses_output_value_by_key() {
        let outputs = vault_outputs();
        assert_eq!(
            CloudFormationParams::parse_output_value_from_key(BUCKET_NAME_OUTPUT, &outputs)
                .as_deref(),
            Some("vault-bucket")
        );
        assert_eq!(
            CloudFormationParams::parse_output_value_from_key("missing", &outputs),
            None
        );
    }

    #[test]
    fn reads_stack_data_from_outputs() {
        let stack = Stack::builder()
            .stack_status(StackStatus::UpdateComplete)
            .stack_status_reason("done")
            .set_outputs(Some(vault_outputs()))
            .build();
        let data = CloudFormationStackData::from_stack(&stack);
        assert_eq!(data.bucket_name.as_deref(), Some("vault-bucket"));
        assert_eq!(
            data.key_arn.as_deref(),
            Some("arn:aws:kms:eu-west-1:123:key/abc")
        );
        assert_eq!(data.version, Some(28));
        assert_eq!(data.status, Some(StackStatus::UpdateComplete));
        assert_eq!(data.status_reason.as_deref(), Some("done"));
    }

    #[test]
    fn ignores_version_that_is_not_a_number() {
        let stack = Stack::builder()
            .outputs(output(STACK_VERSION_OUTPUT, "latest"))
            .build();
        let data = CloudFormationStackData::from_stack(&stack);
        assert_eq!(data.version, None);
        assert_eq!(data.bucket_name, None);
    }

    #[test]
    fn displays_params() {
        let params = CloudFormationParams::from("bucket", Some("key"), "stack");
        assert_eq!(params.to_string(), "bucket: bucket\nkey: key\nstack: stack");
        let without_key =
            CloudFormationParams::new("bucket".to_string(), None, "stack".to_string());
        assert_eq!(
            without_key.to_string(),
            "bucket: bucket\nkey: None\nstack: stack"
        );
    }

    #[test]
    fn displays_stack_data() {
        let data = CloudFormationStackData {
            bucket_name: Some("bucket".to_string()),
            key_arn: None,
            version: Some(28),
            status: Some(StackStatus::CreateComplete),
            status_reason: Some("ok".to_string()),
        };
        assert_eq!(
            data.to_string(),
            "status: CREATE_COMPLETE\nbucket: bucket\nkey: None\nversion: 28\nreason: ok"
        );
    }

    #[test]
    fn displays_stack_summary() {
        let summary = CloudFormationStackSummary {
            stack_name: Some("vault".to_string()),
            stack_id: Some("id".to_string()),
            template_description: None,
            stack_status: Some(StackStatus::CreateComplete),
            stack_status_reason: None,
        };
        assert_eq!(
            summary.to_string(),
            "name: vault\nid: id\ndescription: None\nstatus: CreateComplete"
        );
    }
}

#[cfg(test)]
mod test_vault_stack_filter {
    use super::*;

    fn summary(name: &str, description: Option<&str>, status: StackStatus) -> StackSummary {
        StackSummary::builder()
            .stack_name(name)
            .set_template_description(description.map(ToString::to_string))
            .stack_status(status)
            .build()
    }

    #[test]
    fn accepts_stack_with_vault_description() {
        assert!(is_active_vault_stack(&summary(
            "custom",
            Some("Nitor Vault stack"),
            StackStatus::CreateComplete
        )));
    }

    #[test]
    fn accepts_default_stack_name_without_description() {
        assert!(is_active_vault_stack(&summary(
            "Vault",
            None,
            StackStatus::UpdateComplete
        )));
    }

    #[test]
    fn rejects_other_stacks() {
        assert!(!is_active_vault_stack(&summary(
            "other",
            Some("Something else"),
            StackStatus::CreateComplete
        )));
    }

    #[test]
    fn rejects_deleted_vault_stacks() {
        for status in [StackStatus::DeleteComplete, StackStatus::DeleteInProgress] {
            assert!(!is_active_vault_stack(&summary(
                "vault",
                Some("Nitor Vault stack"),
                status
            )));
        }
    }
}
