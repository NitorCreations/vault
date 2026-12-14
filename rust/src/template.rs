//! Vault `CloudFormation` stack JSON template
//!

use std::sync::LazyLock;

/// Cloudformation stack version.
pub const VAULT_STACK_VERSION: u32 = 28;

/// `Fn::Sub` template for the name of the decrypter Lambda log group.
///
/// The name differs from the default Lambda log group `/aws/lambda/<function>`,
/// so the stack can create it even when the default group already exists.
const DECRYPTER_LOG_GROUP_NAME_TEMPLATE: &str = "/vault/${AWS::StackName}/decrypter";

/// Return Cloudformation stack template JSON.
///
/// Helper for accessing string inside `LazyLock`.
#[inline]
pub fn template() -> &'static str {
    &TEMPLATE_STRING
}

/// Return the name of the decrypter Lambda log group for the given stack.
pub fn decrypter_log_group_name(stack_name: &str) -> String {
    DECRYPTER_LOG_GROUP_NAME_TEMPLATE.replace("${AWS::StackName}", stack_name)
}

/// Return the name of the default Lambda log group of the decrypter function for the given stack.
pub fn default_decrypter_log_group_name(stack_name: &str) -> String {
    format!("/aws/lambda/{stack_name}-decrypter")
}

static TEMPLATE_STRING: LazyLock<String> = LazyLock::new(|| {
    let raw_template = r#"
{
  "AWSTemplateFormatVersion" : "2010-09-09",
  "Description": "Nitor Vault stack",
  "Parameters": {
    "paramBucketName": {
      "Default": "nitor-core-vault",
      "Type": "String",
      "Description": "Name of the vault bucket"
    }
  },
  "Resources": {
    "resourceDecryptRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "Path": "/",
        "AssumeRolePolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Action": "sts:AssumeRole",
              "Effect": "Allow",
              "Principal": {
                "Service": [
                  "ec2.amazonaws.com"
                ]
              }
            }
          ]
        }
      }
    },
    "resourceEncryptRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "Path": "/",
        "AssumeRolePolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Action": "sts:AssumeRole",
              "Effect": "Allow",
              "Principal": {
                "Service": [
                  "ec2.amazonaws.com"
                ]
              }
            }
          ]
        }
      }
    },
    "resourceLambdaRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "Path": "/",
        "AssumeRolePolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Action": "sts:AssumeRole",
              "Effect": "Allow",
              "Principal": {
                "Service": [
                  "lambda.amazonaws.com",
                  "edgelambda.amazonaws.com"
                ]
              }
            }
          ]
        },
        "ManagedPolicyArns": [
          "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
        ]
      }
    },
    "kmsKey": {
      "Type": "AWS::KMS::Key",
      "Properties": {
        "KeyPolicy": {
          "Version": "2012-10-17",
          "Id": "key-default-2",
          "Statement": [
            {
              "Action": [
                "kms:*"
              ],
              "Principal": {
                "AWS": {
                  "Fn::Join": [
                    "",
                    [
                      "arn:aws:iam::",
                      {
                        "Ref": "AWS::AccountId"
                      },
                      ":root"
                    ]
                  ]
                }
              },
              "Resource": "*",
              "Effect": "Allow",
              "Sid": "allowAdministration"
            }
          ]
        },
        "Description": "Key for encrypting / decrypting secrets",
        "EnableKeyRotation": true
      }
    },
    "vaultBucket": {
      "Type": "AWS::S3::Bucket",
      "Properties": {
        "BucketName": {
          "Ref": "paramBucketName"
        },
        "PublicAccessBlockConfiguration": {
          "BlockPublicAcls": true,
          "BlockPublicPolicy": true,
          "IgnorePublicAcls": true,
          "RestrictPublicBuckets": true
        }
      }
    },
    "iamPolicyEncrypt": {
      "Type": "AWS::IAM::ManagedPolicy",
      "Properties": {
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Action": [
                "s3:GetObject",
                "s3:PutObject",
                "s3:DeleteObject"
              ],
              "Resource": {
                "Fn::Join": [
                  "",
                  [
                    "arn:aws:s3:::",
                    {
                      "Ref": "paramBucketName"
                    },
                    "/*"
                  ]
                ]
              },
              "Effect": "Allow",
              "Sid": "putVaultItems"
            },
            {
              "Action": [
                "s3:ListBucket"
              ],
              "Resource": {
                "Fn::Join": [
                  "",
                  [
                    "arn:aws:s3:::",
                    {
                      "Ref": "paramBucketName"
                    }
                  ]
                ]
              },
              "Effect": "Allow",
              "Sid": "listVault"
            },
            {
              "Action": [
                "cloudformation:DescribeStacks"
              ],
              "Resource": {
                "Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"
              },
              "Effect": "Allow",
              "Sid": "describeVault"
            },
            {
              "Action": [
                "kms:Decrypt",
                "kms:Encrypt",
                "kms:GenerateDataKey"
              ],
              "Resource": {
                "Fn::GetAtt": [
                  "kmsKey",
                  "Arn"
                ]
              },
              "Effect": "Allow",
              "Sid": "allowEncrypt"
            },
            {
              "Sid": "InvokeLambdaPermission",
              "Effect": "Allow",
              "Action": [
                "lambda:InvokeFunction"
              ],
              "Resource": {
                "Fn::GetAtt": [
                  "lambdaDecrypter",
                  "Arn"
                ]
              }
            }
          ]
        },
        "Description": "Policy to allow encrypting and decrypting vault secrets",
        "Roles": [
          {
            "Ref": "resourceEncryptRole"
          }
        ]
      }
    },
    "iamPolicyDecrypt": {
      "Type": "AWS::IAM::ManagedPolicy",
      "Properties": {
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Action": [
                "s3:GetObject"
              ],
              "Resource": {
                "Fn::Join": [
                  "",
                  [
                    "arn:aws:s3:::",
                    {
                      "Ref": "paramBucketName"
                    },
                    "/*"
                  ]
                ]
              },
              "Effect": "Allow",
              "Sid": "getVaultItems"
            },
            {
              "Action": [
                "s3:ListBucket"
              ],
              "Resource": {
                "Fn::Join": [
                  "",
                  [
                    "arn:aws:s3:::",
                    {
                      "Ref": "paramBucketName"
                    }
                  ]
                ]
              },
              "Effect": "Allow",
              "Sid": "listVault"
            },
            {
              "Action": [
                "cloudformation:DescribeStacks"
              ],
              "Resource": {
                "Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"
              },
              "Effect": "Allow",
              "Sid": "describeVault"
            },
            {
              "Action": [
                "kms:Decrypt"
              ],
              "Resource": {
                "Fn::GetAtt": [
                  "kmsKey",
                  "Arn"
                ]
              },
              "Effect": "Allow",
              "Sid": "allowDecrypt"
            },
            {
              "Sid": "InvokeLambdaPermission",
              "Effect": "Allow",
              "Action": [
                "lambda:InvokeFunction"
              ],
              "Resource": {
                "Fn::GetAtt": [
                  "lambdaDecrypter",
                  "Arn"
                ]
              }
            }
          ]
        },
        "Description": "Policy to allow decrypting vault secrets",
        "Roles": [
          {
            "Ref": "resourceDecryptRole"
          },
          {
            "Ref": "resourceLambdaRole"
          }
        ]
      }
    },
    "lambdaDecrypterLogGroup": {
      "Type": "AWS::Logs::LogGroup",
      "Properties": {
        "LogGroupName": {
          "Fn::Sub": "{DECRYPTER_LOG_GROUP_NAME_TEMPLATE}"
        },
        "RetentionInDays": 30
      }
    },
    "lambdaDecrypter": {
      "Type": "AWS::Lambda::Function",
      "Properties": {
        "Description": {
          "Fn::Sub": "Nitor Vault ${AWS::StackName} Decrypter"
        },
        "Handler": "index.handler",
        "MemorySize": 128,
        "Runtime": "python3.12",
        "Timeout": 300,
        "Role": {
          "Fn::GetAtt": [
            "resourceLambdaRole",
            "Arn"
          ]
        },
        "FunctionName": {
          "Fn::Sub": "${AWS::StackName}-decrypter"
        },
        "LoggingConfig": {
          "LogGroup": {
            "Ref": "lambdaDecrypterLogGroup"
          }
        },
        "Code": {
          "ZipFile": {
            "Fn::Join": [
              "\n",
              [
                "import base64",
                "import json",
                "import logging",
                "import urllib.request",
                "import boto3",
                "log = logging.getLogger()",
                "log.setLevel(logging.INFO)",
                "kms = boto3.client('kms')",
                "SUCCESS = 'SUCCESS'",
                "FAILED = 'FAILED'",
                "def send_response(event, status, reason, data):",
                "    body = json.dumps({",
                "        'Status': status,",
                "        'Reason': reason,",
                "        'PhysicalResourceId': event.get('LogicalResourceId'),",
                "        'StackId': event.get('StackId'),",
                "        'RequestId': event.get('RequestId'),",
                "        'LogicalResourceId': event.get('LogicalResourceId'),",
                "        'NoEcho': True,",
                "        'Data': data,",
                "    }).encode('utf-8')",
                "    headers = {'Content-Type': '', 'Content-Length': str(len(body))}",
                "    request = urllib.request.Request(event['ResponseURL'], data=body, headers=headers, method='PUT')",
                "    with urllib.request.urlopen(request, timeout=60) as response:",
                "        response.read()",
                "def handler(event, context):",
                "    try:",
                "        ciphertext = event['ResourceProperties']['Ciphertext']",
                "        plaintext = kms.decrypt(CiphertextBlob=base64.b64decode(ciphertext)).get('Plaintext').decode()",
                "    except Exception as e:",
                "        error_msg = 'Failed to decrypt: ' + type(e).__name__ + ': ' + str(e)",
                "        log.error(error_msg)",
                "        send_response(event, FAILED, error_msg, {})",
                "        raise Exception(error_msg)",
                "    send_response(event, SUCCESS, 'Decrypt successful', {'Plaintext': plaintext})"
              ]
            ]
          }
        }
      }
    }
  },
  "Outputs": {
    "vaultBucketName": {
      "Description": "Vault Bucket",
      "Value": {
        "Ref": "vaultBucket"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "vaultBucketName"
            ]
          ]
        }
      }
    },
    "kmsKeyArn": {
      "Description": "KMS key Arn",
      "Value": {
        "Fn::GetAtt": [
          "kmsKey",
          "Arn"
        ]
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "kmsKeyArn"
            ]
          ]
        }
      }
    },
    "decryptRole": {
      "Description": "The role for decrypting",
      "Value": {
        "Ref": "resourceDecryptRole"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "decryptRole"
            ]
          ]
        }
      }
    },
    "encryptRole": {
      "Description": "The role for encrypting",
      "Value": {
        "Ref": "resourceEncryptRole"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "encryptRole"
            ]
          ]
        }
      }
    },
    "decryptPolicy": {
      "Description": "The policy for decrypting",
      "Value": {
        "Ref": "iamPolicyDecrypt"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "decryptPolicy"
            ]
          ]
        }
      }
    },
    "encryptPolicy": {
      "Description": "The policy for decrypting",
      "Value": {
        "Ref": "iamPolicyEncrypt"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "encryptPolicy"
            ]
          ]
        }
      }
    },
    "vaultStackVersion": {
      "Description": "The version of the currently deployed vault stack template",
      "Value": "{VAULT_STACK_VERSION}",
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "vaultStackVersion"
            ]
          ]
        }
      }
    },
    "lambdaDecrypterArn": {
      "Description": "Decrypter Lambda function ARN",
      "Value": {
        "Fn::Sub": "${lambdaDecrypter.Arn}"
      },
      "Export": {
        "Name": {
          "Fn::Join": [
            ":",
            [
              {
                "Ref": "AWS::StackName"
              },
              "lambdaDecrypterArn"
            ]
          ]
        }
      }
    }
  }
}"#;
    raw_template
        .replace(
            "{VAULT_STACK_VERSION}",
            VAULT_STACK_VERSION.to_string().as_str(),
        )
        .replace(
            "{DECRYPTER_LOG_GROUP_NAME_TEMPLATE}",
            DECRYPTER_LOG_GROUP_NAME_TEMPLATE,
        )
});

/// Parse the template JSON for the test modules.
#[cfg(test)]
fn parsed_template() -> serde_json::Value {
    serde_json::from_str(template()).expect("Template should be valid JSON")
}

#[cfg(test)]
mod test {
    use super::*;
    use std::io::{BufWriter, Write};

    #[test]
    fn write_template_to_file() {
        // Write the CloudFormation template JSON to the git-ignored `rust/template.json`,
        // so the generated template can be inspected,
        // or diffed against a deployed stack or a copy written by another version.
        let file = std::fs::File::create("template.json").expect("Unable to create template file");
        let mut writer = BufWriter::new(file);
        writer
            .write_all(template().as_bytes())
            .expect("Unable to write data");
        writer
            .write_all("\n".as_ref())
            .expect("Unable to write data");

        writer.flush().expect("Unable to flush data");
    }
}

#[cfg(test)]
mod test_decrypter {
    use super::*;

    fn decrypter_code(template: &serde_json::Value) -> String {
        let join =
            &template["Resources"]["lambdaDecrypter"]["Properties"]["Code"]["ZipFile"]["Fn::Join"];
        let separator = join[0].as_str().expect("Join separator should be a string");
        join[1]
            .as_array()
            .expect("Join lines should be an array")
            .iter()
            .map(|line| line.as_str().expect("Code line should be a string"))
            .collect::<Vec<_>>()
            .join(separator)
    }

    #[test]
    fn template_parses_as_json() {
        assert!(parsed_template().is_object());
    }

    #[test]
    fn decrypter_does_not_use_cfnresponse() {
        let code = decrypter_code(&parsed_template());
        assert!(!code.contains("cfnresponse"));
    }

    #[test]
    fn decrypter_response_sets_no_echo() {
        let code = decrypter_code(&parsed_template());
        assert!(code.contains("'NoEcho': True"));
    }

    #[test]
    fn decrypter_does_not_print_or_log_on_success() {
        let code = decrypter_code(&parsed_template());
        assert!(!code.contains("print("));
        assert!(!code.contains("log.info"));
    }

    #[test]
    fn decrypter_logs_to_log_group_with_retention() {
        let template = parsed_template();
        let function = &template["Resources"]["lambdaDecrypter"];
        let log_group_name = function["Properties"]["LoggingConfig"]["LogGroup"]["Ref"]
            .as_str()
            .expect("LoggingConfig should reference a log group resource");
        let log_group = &template["Resources"][log_group_name];
        assert_eq!(log_group["Type"], "AWS::Logs::LogGroup");
        assert_eq!(log_group["Properties"]["RetentionInDays"], 30);
        assert_eq!(
            log_group["Properties"]["LogGroupName"]["Fn::Sub"],
            DECRYPTER_LOG_GROUP_NAME_TEMPLATE
        );
    }

    #[test]
    fn decrypter_log_group_name_differs_from_default() {
        let name = decrypter_log_group_name("vault");
        assert_eq!(name, "/vault/vault/decrypter");
        assert_ne!(name, default_decrypter_log_group_name("vault"));
        assert_eq!(
            default_decrypter_log_group_name("vault"),
            "/aws/lambda/vault-decrypter"
        );
    }

    #[test]
    fn stack_version_output_matches_constant() {
        let template = parsed_template();
        assert_eq!(VAULT_STACK_VERSION, 28);
        assert_eq!(
            template["Outputs"]["vaultStackVersion"]["Value"],
            VAULT_STACK_VERSION.to_string()
        );
    }
}

#[cfg(test)]
mod test_resources {
    use super::*;

    #[test]
    fn kms_key_enables_key_rotation() {
        let template = parsed_template();
        let kms_key = &template["Resources"]["kmsKey"];
        assert_eq!(kms_key["Type"], "AWS::KMS::Key");
        assert_eq!(kms_key["Properties"]["EnableKeyRotation"], true);
    }

    #[test]
    fn vault_bucket_blocks_public_access() {
        let template = parsed_template();
        let bucket = &template["Resources"]["vaultBucket"];
        assert_eq!(bucket["Type"], "AWS::S3::Bucket");
        let block = &bucket["Properties"]["PublicAccessBlockConfiguration"];
        for setting in [
            "BlockPublicAcls",
            "BlockPublicPolicy",
            "IgnorePublicAcls",
            "RestrictPublicBuckets",
        ] {
            assert_eq!(block[setting], true, "{setting} should be true");
        }
    }
}
