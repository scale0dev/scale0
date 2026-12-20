// SPDX-License-Identifier: BUSL-1.1
//! Mapping real AWS SDK errors to the provider contract's [`ErrorKind`] (AWS-003, ENG-03 §4).
//!
//! Classification works from the service error *code*, never from message text; the only text
//! parsed is the action name inside an authorization failure, to tell the user what to grant.

use aws_smithy_runtime_api::client::result::SdkError;
use aws_smithy_types::error::metadata::ProvideErrorMetadata;
use scale0_provider_sdk::{ErrorKind, ProviderError};

/// Classify a service error code.
#[must_use]
pub fn classify_code(code: &str, message: &str) -> ErrorKind {
    match code {
        "AuthFailure"
        | "UnrecognizedClientException"
        | "ExpiredToken"
        | "ExpiredTokenException"
        | "InvalidClientTokenId"
        | "InvalidAccessKeyId"
        | "SignatureDoesNotMatch"
        | "MissingAuthenticationToken"
        | "RequestExpired" => ErrorKind::Unauthenticated,
        "UnauthorizedOperation"
        | "AccessDenied"
        | "AccessDeniedException"
        | "AuthorizationError"
        | "Client.UnauthorizedOperation"
        | "UnauthorizedAccess"
        | "OperationNotPermitted"
        | "Forbidden" => ErrorKind::PermissionDenied {
            missing: missing_actions(message),
        },
        "VpcLimitExceeded"
        | "InstanceLimitExceeded"
        | "InternetGatewayLimitExceeded"
        | "AddressLimitExceeded"
        | "VcpuLimitExceeded"
        | "MaxSpotInstanceCountExceeded"
        | "SecurityGroupLimitExceeded"
        | "RulesPerSecurityGroupLimitExceeded"
        | "SubnetLimitExceeded"
        | "LimitExceededException"
        | "LimitExceeded"
        | "TooManyBuckets"
        | "RepositoryLimitExceeded" => ErrorKind::QuotaExceeded {
            quota: code.to_string(),
            hint_url: None,
        },
        "RequestLimitExceeded"
        | "Throttling"
        | "ThrottlingException"
        | "ThrottledException"
        | "TooManyRequestsException"
        | "SlowDown"
        | "RequestThrottled"
        | "ProvisionedThroughputExceededException" => ErrorKind::Throttled,
        "InsufficientInstanceCapacity" | "InsufficientCapacity" | "InsufficientHostCapacity" => {
            ErrorKind::CapacityUnavailable
        }
        "Unsupported" | "UnsupportedOperation" => ErrorKind::CapacityUnavailable,
        "DependencyViolation"
        | "ResourceInUse"
        | "ResourceInUseException"
        | "DeleteConflict"
        | "VolumeInUse"
        | "InvalidGroup.InUse"
        | "InvalidSubnet.InUse"
        | "InvalidDBInstanceState"
        | "InvalidDBInstanceStateFault"
        | "InvalidDBSubnetGroupStateFault"
        | "InvalidIPAddress.InUse"
        | "ClusterContainsServicesException"
        | "ClusterContainsTasksException" => ErrorKind::DependencyViolation,
        "InvalidParameterValue"
        | "InvalidParameter"
        | "InvalidParameterException"
        | "ValidationError"
        | "ValidationException"
        | "InvalidAMIID.Malformed"
        | "InvalidAMIID.NotFound"
        | "InvalidAMIID.Unavailable"
        | "InvalidInstanceType"
        | "InvalidCidr"
        | "InvalidVpc.Range"
        | "InvalidSubnet.Range"
        | "InvalidBucketName"
        | "InvalidArgument"
        | "InvalidInputException"
        | "MalformedPolicyDocument" => {
            // IAM is eventually consistent: a just-created instance profile is rejected as an
            // invalid parameter for a few seconds.
            if message.contains("sts:AssumeRole")
                || message.contains("iamInstanceProfile")
                || message.contains("Invalid IAM Instance Profile")
            {
                ErrorKind::Transient
            } else {
                ErrorKind::InvalidSpec
            }
        }
        "InvalidParameterCombination"
        | "InvalidPermission.Duplicate"
        | "EntityAlreadyExists"
        | "InvalidVpcID.Duplicate"
        | "BucketAlreadyExists"
        | "BucketAlreadyOwnedByYou"
        | "RepositoryAlreadyExistsException"
        | "ResourceAlreadyExistsException"
        | "ParameterAlreadyExists"
        | "DuplicateLoadBalancerName"
        | "DuplicateTargetGroupName"
        | "DuplicateListener"
        | "ConditionalRequestConflict"
        | "InvalidKeyPair.Duplicate"
        | "InvalidGroup.Duplicate"
        | "IdempotentParameterMismatch"
        | "ResourceAlreadyAssociated"
        | "Resource.AlreadyAssociated"
        | "InvalidPermission.Duplicate "
        | "PreconditionFailed" => ErrorKind::Conflict,
        "NoSuchEntity"
        | "NoSuchBucket"
        | "NoSuchKey"
        | "NotFound"
        | "NoSuchLifecycleConfiguration"
        | "ImageNotFoundException"
        | "RepositoryNotFoundException"
        | "ResourceNotFoundException"
        | "ParameterNotFound"
        | "LifecyclePolicyNotFoundException" => ErrorKind::NotFound,
        "InternalError"
        | "InternalFailure"
        | "ServiceUnavailable"
        | "ServiceUnavailableException"
        | "Unavailable"
        | "RequestTimeout"
        | "RequestTimeoutException"
        | "ServerException"
        | "InternalServerError"
        | "BadGateway"
        | "GatewayTimeout" => ErrorKind::Transient,
        c if c.ends_with(".NotFound")
            || c.ends_with("NotFound")
            || c.ends_with("NotFoundException")
            || c.ends_with("NotFoundFault") =>
        {
            ErrorKind::NotFound
        }
        c if c.ends_with(".Duplicate")
            || c.ends_with("AlreadyExists")
            || c.ends_with("AlreadyExistsFault") =>
        {
            ErrorKind::Conflict
        }
        c if c.ends_with("LimitExceeded") || c.ends_with("LimitExceededException") => {
            ErrorKind::QuotaExceeded {
                quota: c.to_string(),
                hint_url: None,
            }
        }
        _ => ErrorKind::Internal,
    }
}

fn missing_actions(message: &str) -> Vec<String> {
    // "... is not authorized to perform: ec2:CreateVpc on resource: ..."
    message
        .split("perform: ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .map(|a| vec![a.trim_end_matches(&[',', '.'][..]).to_string()])
        .unwrap_or_default()
}

/// Convert an SDK error, naming the operation that failed.
#[must_use]
pub fn from_sdk<E, R>(operation: &str, err: &SdkError<E, R>) -> ProviderError
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
    R: std::fmt::Debug,
{
    let (kind, detail) = match err {
        SdkError::TimeoutError(_) => (ErrorKind::Timeout, "request timed out".to_string()),
        SdkError::DispatchFailure(d) => {
            // Failing to obtain credentials (a role that cannot be assumed) is an auth problem,
            // not a network blip; a connect timeout is a blip, not an exhausted deadline.
            let text = format!("{d:?}").to_ascii_lowercase();
            if d.is_user() || text.contains("credentials") || text.contains("assumerole") {
                (
                    ErrorKind::Unauthenticated,
                    "credentials could not be obtained".to_string(),
                )
            } else {
                (
                    ErrorKind::Transient,
                    "could not reach the service".to_string(),
                )
            }
        }
        SdkError::ResponseError(_) => (ErrorKind::Transient, "unreadable response".to_string()),
        SdkError::ConstructionFailure(_) => (ErrorKind::InvalidSpec, "invalid request".to_string()),
        _ => {
            let code = err.code().unwrap_or("Unknown");
            let msg = err.message().unwrap_or("");
            (classify_code(code, msg), format!("{code}: {}", scrub(msg)))
        }
    };
    ProviderError::new(kind, format!("{operation}: {detail}"))
}

/// Error messages can embed encoded authorization blobs; keep them short and single-line.
fn scrub(msg: &str) -> String {
    msg.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect()
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    fn kind(code: &str) -> &'static str {
        classify_code(code, "").name()
    }

    #[test]
    fn real_aws_codes_map_to_the_contract_kinds() {
        for (code, want) in [
            ("AuthFailure", "unauthenticated"),
            ("ExpiredToken", "unauthenticated"),
            ("UnauthorizedOperation", "permission_denied"),
            ("AccessDenied", "permission_denied"),
            ("VpcLimitExceeded", "quota_exceeded"),
            ("InstanceLimitExceeded", "quota_exceeded"),
            ("VcpuLimitExceeded", "quota_exceeded"),
            ("RequestLimitExceeded", "throttled"),
            ("Throttling", "throttled"),
            ("SlowDown", "throttled"),
            ("InsufficientInstanceCapacity", "capacity_unavailable"),
            ("DependencyViolation", "dependency_violation"),
            ("DeleteConflict", "dependency_violation"),
            ("InvalidParameterValue", "invalid_spec"),
            ("InvalidVpcID.NotFound", "not_found"),
            ("InvalidGroup.NotFound", "not_found"),
            ("NoSuchEntity", "not_found"),
            ("NoSuchBucket", "not_found"),
            ("InvalidPermission.Duplicate", "conflict"),
            ("EntityAlreadyExists", "conflict"),
            ("PreconditionFailed", "conflict"),
            ("InternalError", "transient"),
            ("ServiceUnavailable", "transient"),
            ("SomethingNobodyHasSeen", "internal"),
        ] {
            assert_eq!(kind(code), want, "{code}");
        }
    }

    #[test]
    fn iam_propagation_delay_is_retryable_not_an_invalid_spec() {
        let k = classify_code(
            "InvalidParameterValue",
            "Value (s0-x-host) for parameter iamInstanceProfile.name is invalid. Invalid IAM Instance Profile name",
        );
        assert_eq!(k.name(), "transient");
    }

    #[test]
    fn permission_errors_name_the_missing_action() {
        let k = classify_code(
            "UnauthorizedOperation",
            "You are not authorized to perform: ec2:CreateVpc on resource: arn:aws:ec2:us-east-1:ACCOUNT:vpc/*",
        );
        match k {
            ErrorKind::PermissionDenied { missing } => assert_eq!(missing, vec!["ec2:CreateVpc"]),
            other => panic!("{other:?}"),
        }
    }
}
