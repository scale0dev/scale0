// SPDX-License-Identifier: BUSL-1.1
//! Source builds in the customer's account (ENG-12 §4): a CodeBuild project per registry builds
//! the sources and pushes to the registry; images are then referred to by digest.
//!
//! The build specification is fixed text. Everything a user can influence (URL, commit,
//! directory, tag) reaches it only as quoted environment variables (PROD-003).

use crate::connect::Bound;
use crate::iam;
use crate::tags::{marker_tags, object_name};
use aws_sdk_codebuild::types::{
    ArtifactsType, ComputeType, EnvironmentType, EnvironmentVariable, EnvironmentVariableType,
    ProjectArtifacts, ProjectEnvironment, ProjectSource, SortOrderType, SourceType, StatusType,
    Tag,
};
use aws_sdk_ecr::types::ImageIdentifier;
use scale0_provider_sdk::{ErrorKind, OpContext, OwnershipMarker, ProviderError};

const BUILD_IMAGE: &str = "aws/codebuild/amazonlinux-x86_64-standard:6.0";
const TIMEOUT_MINUTES: i32 = 20;
const LOG_RETENTION_DAYS: i32 = 14;

const BUILDSPEC: &str = r#"version: 0.2
phases:
  pre_build:
    commands:
      - aws ecr get-login-password | docker login --username AWS --password-stdin "${IMAGE%%/*}"
      - |
        set -eu
        if [ -n "${GIT_URL:-}" ]; then
          git init -q src
          git -C src fetch -q --depth 1 "$GIT_URL" "$GIT_COMMIT"
          git -C src checkout -q FETCH_HEAD
        else
          aws s3 cp "$ARCHIVE" context.tar.gz
          mkdir src
          tar -xzf context.tar.gz -C src
        fi
  build:
    commands:
      - docker build -t "$IMAGE" "src/$SUBDIR"
      - docker push "$IMAGE"
"#;

/// Where the sources come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A pinned `https` git URL (ADR-0029).
    Git {
        url: String,
        commit: String,
        subdir: String,
    },
    /// A `tar.gz` of the build context in the state bucket (`s3://bucket/key`).
    Archive { uri: String },
}

fn invalid(message: &str) -> ProviderError {
    ProviderError::new(ErrorKind::InvalidSpec, message.to_string())
}

/// Parse `https://host/owner/repo.git#<commit>[:<dir>]`.
///
/// # Errors
/// `InvalidSpec` for anything that is not an unambiguous pinned `https` URL.
pub fn parse_git(context: &str) -> Result<Source, ProviderError> {
    let (url, rest) = context
        .split_once('#')
        .ok_or_else(|| invalid("a git build needs a pinned commit (`url#commit`)"))?;
    let (commit, subdir) = rest.split_once(':').unwrap_or((rest, ""));
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./".contains(c);
    if !url.starts_with("https://") || !url["https://".len()..].chars().all(plain) {
        return Err(invalid(
            "the git URL must be a plain https repository address",
        ));
    }
    if commit.len() < 40 || !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid("the git commit must be a full commit id"));
    }
    if !subdir.chars().all(plain)
        || subdir.starts_with(['/', '-'])
        || subdir.split('/').any(|p| p == "..")
    {
        return Err(invalid(
            "the build directory must stay inside the repository",
        ));
    }
    Ok(Source::Git {
        url: url.to_string(),
        commit: commit.to_string(),
        subdir: subdir.to_string(),
    })
}

/// What is known about one image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Build {
    /// Still building; ask again.
    Building,
    /// `repository@sha256:…`
    Ready { image: String },
}

/// The repository images are pushed to and pulled from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    pub name: String,
    pub uri: String,
    pub arn: String,
}

/// The builder is named like its repository; its role has the 64 character IAM limit.
fn role_name(op: &OpContext, name: &str) -> String {
    object_name(&op.marker, "bld", name, 64)
}

fn log_group(project: &str) -> String {
    format!("/aws/codebuild/{project}")
}

fn policy(repo: &Repo, archive_bucket: Option<&str>) -> String {
    // arn:aws:ecr:<region>:<account>:repository/<name>
    let mut parts = repo.arn.split(':').skip(3);
    let region = parts.next().unwrap_or("*");
    let account = parts.next().unwrap_or("*");
    let logs = format!(
        "arn:aws:logs:{region}:{account}:log-group:{}:*",
        log_group(&repo.name)
    );
    let mut statements = vec![
        serde_json::json!({"Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": logs}),
        serde_json::json!({"Effect": "Allow", "Action": "ecr:GetAuthorizationToken",
            "Resource": "*"}),
        serde_json::json!({"Effect": "Allow",
            "Action": ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage",
                       "ecr:GetDownloadUrlForLayer", "ecr:InitiateLayerUpload",
                       "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage"],
            "Resource": repo.arn}),
    ];
    if let Some(bucket) = archive_bucket {
        statements.push(
            serde_json::json!({"Effect": "Allow", "Action": "s3:GetObject",
            "Resource": format!("arn:aws:s3:::{bucket}/*")}),
        );
    }
    serde_json::json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn model<T>(r: Result<T, aws_sdk_codebuild::error::BuildError>) -> Result<T, ProviderError> {
    r.map_err(|e| ProviderError::internal(e.to_string()))
}

async fn project_exists(b: &Bound, op: &OpContext, name: &str) -> Result<bool, ProviderError> {
    let out = b
        .gate
        .read(
            op,
            "codebuild:BatchGetProjects",
            b.clients.codebuild.batch_get_projects().names(name).send(),
        )
        .await?;
    Ok(!out.projects().is_empty())
}

/// Create (or converge) the builder of `repo`: log group, role and project.
pub async fn ensure_builder(
    b: &Bound,
    op: &OpContext,
    marker: &OwnershipMarker,
    name: &str,
    repo: &Repo,
    boundary: Option<&str>,
    archive_bucket: Option<&str>,
) -> Result<(), ProviderError> {
    let tags = marker_tags(marker, &repo.name);
    let group = log_group(&repo.name);
    let logs = &b.clients.logs;
    match b
        .gate
        .write(
            op,
            "logs:CreateLogGroup",
            logs.create_log_group()
                .log_group_name(&group)
                .set_tags(Some(tags.clone().into_iter().collect()))
                .send(),
        )
        .await
    {
        Ok(_) => {}
        Err(e) if matches!(e.kind, ErrorKind::Conflict) => {}
        Err(e) => return Err(e),
    }
    b.gate
        .write(
            op,
            "logs:PutRetentionPolicy",
            logs.put_retention_policy()
                .log_group_name(&group)
                .retention_in_days(LOG_RETENTION_DAYS)
                .send(),
        )
        .await?;
    let role = iam::ensure_service_role(
        b,
        op,
        marker,
        &role_name(op, name),
        "codebuild.amazonaws.com",
        &policy(repo, archive_bucket),
        boundary,
    )
    .await?;
    if project_exists(b, op, &repo.name).await? {
        return Ok(());
    }
    let project_tags: Vec<Tag> = tags
        .iter()
        .map(|(k, v)| Tag::builder().key(k).value(v).build())
        .collect();
    let source = model(
        ProjectSource::builder()
            .r#type(SourceType::NoSource)
            .buildspec(BUILDSPEC)
            .build(),
    )?;
    let artifacts = model(
        ProjectArtifacts::builder()
            .r#type(ArtifactsType::NoArtifacts)
            .build(),
    )?;
    let environment = model(
        ProjectEnvironment::builder()
            .r#type(EnvironmentType::LinuxContainer)
            .image(BUILD_IMAGE)
            .compute_type(ComputeType::BuildGeneral1Small)
            // Needed to run `docker build`.
            .privileged_mode(true)
            .build(),
    )?;
    // A role is not usable for a few seconds after it is created.
    let mut attempt = 0u32;
    loop {
        let created = b
            .gate
            .write(
                op,
                "codebuild:CreateProject",
                b.clients
                    .codebuild
                    .create_project()
                    .name(&repo.name)
                    .source(source.clone())
                    .artifacts(artifacts.clone())
                    .environment(environment.clone())
                    .service_role(&role)
                    .timeout_in_minutes(TIMEOUT_MINUTES)
                    .set_tags(Some(project_tags.clone()))
                    .send(),
            )
            .await;
        match created {
            Ok(_) => return Ok(()),
            Err(e) if matches!(e.kind, ErrorKind::Conflict) => return Ok(()),
            Err(e) if matches!(e.kind, ErrorKind::Transient) && attempt < 8 => {
                attempt += 1;
                op.guard(async {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Ok(())
                })
                .await?;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn digest_of(
    b: &Bound,
    op: &OpContext,
    repo: &Repo,
    tag: &str,
) -> Result<Option<String>, ProviderError> {
    let r = b
        .gate
        .read(
            op,
            "ecr:DescribeImages",
            b.clients
                .ecr
                .describe_images()
                .repository_name(&repo.name)
                .image_ids(ImageIdentifier::builder().image_tag(tag).build())
                .send(),
        )
        .await;
    match r {
        Ok(o) => Ok(o
            .image_details()
            .first()
            .and_then(|d| d.image_digest())
            .map(str::to_string)),
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

fn variable(name: &str, value: &str) -> Result<EnvironmentVariable, ProviderError> {
    model(
        EnvironmentVariable::builder()
            .name(name)
            .value(value)
            .r#type(EnvironmentVariableType::Plaintext)
            .build(),
    )
}

/// The newest build of `tag`: its status, the operation that started it and its log link.
async fn newest_build(
    b: &Bound,
    op: &OpContext,
    project: &str,
    tag: &str,
) -> Result<Option<(StatusType, String, String)>, ProviderError> {
    let ids = b
        .gate
        .read(
            op,
            "codebuild:ListBuildsForProject",
            b.clients
                .codebuild
                .list_builds_for_project()
                .project_name(project)
                .sort_order(SortOrderType::Descending)
                .send(),
        )
        .await?;
    let ids: Vec<String> = ids.ids().iter().take(20).cloned().collect();
    if ids.is_empty() {
        return Ok(None);
    }
    let builds = b
        .gate
        .read(
            op,
            "codebuild:BatchGetBuilds",
            b.clients
                .codebuild
                .batch_get_builds()
                .set_ids(Some(ids))
                .send(),
        )
        .await?;
    // `batch_get_builds` does not promise the order of the ids.
    let newest = builds
        .builds()
        .iter()
        .filter(|x| {
            x.environment().is_some_and(|e| {
                e.environment_variables()
                    .iter()
                    .any(|v| v.name() == "IMAGE_TAG" && v.value() == tag)
            })
        })
        .max_by_key(|x| x.start_time().map(|t| t.secs()));
    Ok(newest.map(|x| {
        let started_by = x
            .environment()
            .and_then(|e| {
                e.environment_variables()
                    .iter()
                    .find(|v| v.name() == "OP_ID")
            })
            .map(|v| v.value().to_string())
            .unwrap_or_default();
        let mut link = x
            .logs()
            .and_then(|l| l.deep_link())
            .unwrap_or_default()
            .to_string();
        // Why a phase failed, as the service words it (the commands are fixed text).
        for phase in x.phases() {
            if matches!(phase.phase_status(), Some(StatusType::Failed)) {
                let why: Vec<&str> = phase
                    .contexts()
                    .iter()
                    .filter_map(|c| c.message())
                    .filter(|m| !m.is_empty())
                    .collect();
                link.push_str(&format!(
                    " ({:?}: {})",
                    phase.phase_type().map(|t| t.as_str()).unwrap_or("phase"),
                    why.join("; ")
                ));
            }
        }
        (
            x.build_status().cloned().unwrap_or(StatusType::InProgress),
            started_by,
            link,
        )
    }))
}

/// The image tagged `tag`, building it if it does not exist. Never blocks on the build (PRV-017).
///
/// # Errors
/// A build this operation started and that failed is `InvalidSpec`, naming the log.
pub async fn ensure_image(
    b: &Bound,
    op: &OpContext,
    repo: &Repo,
    source: &Source,
    tag: &str,
) -> Result<Build, ProviderError> {
    if let Some(digest) = digest_of(b, op, repo, tag).await? {
        return Ok(Build::Ready {
            image: format!("{}@{digest}", repo.uri),
        });
    }
    match newest_build(b, op, &repo.name, tag).await? {
        Some((StatusType::InProgress, ..)) => return Ok(Build::Building),
        // Succeeded without an image being visible yet.
        Some((StatusType::Succeeded, by, _)) if by == op.trace.op_id => {
            return Ok(Build::Building);
        }
        Some((status, by, link)) if by == op.trace.op_id => {
            return Err(ProviderError::new(
                ErrorKind::InvalidSpec,
                format!("the image build ended as {status}; see {link}"),
            ));
        }
        _ => {}
    }
    let mut vars = vec![
        variable("IMAGE", &format!("{}:{tag}", repo.uri))?,
        variable("IMAGE_TAG", tag)?,
        variable("OP_ID", &op.trace.op_id)?,
    ];
    match source {
        Source::Git {
            url,
            commit,
            subdir,
        } => {
            vars.push(variable("GIT_URL", url)?);
            vars.push(variable("GIT_COMMIT", commit)?);
            vars.push(variable("SUBDIR", subdir)?);
        }
        Source::Archive { uri } => {
            vars.push(variable("ARCHIVE", uri)?);
            vars.push(variable("SUBDIR", "")?);
        }
    }
    b.gate
        .write(
            op,
            "codebuild:StartBuild",
            b.clients
                .codebuild
                .start_build()
                .project_name(&repo.name)
                .set_environment_variables_override(Some(vars))
                .send(),
        )
        .await?;
    Ok(Build::Building)
}

/// Remove the builder of the repository `project` (idempotent). Without permission to see
/// builders there cannot be one, so that is not an error.
pub async fn delete_builder(
    b: &Bound,
    op: &OpContext,
    name: &str,
    project: &str,
) -> Result<(), ProviderError> {
    match project_exists(b, op, project).await {
        Ok(true) => {
            b.gate
                .write(
                    op,
                    "codebuild:DeleteProject",
                    b.clients.codebuild.delete_project().name(project).send(),
                )
                .await?;
        }
        Ok(false) => {}
        Err(e) if matches!(e.kind, ErrorKind::PermissionDenied { .. }) => return Ok(()),
        Err(e) => return Err(e),
    }
    let r = b
        .gate
        .write(
            op,
            "logs:DeleteLogGroup",
            b.clients
                .logs
                .delete_log_group()
                .log_group_name(log_group(project))
                .send(),
        )
        .await;
    match r {
        Ok(_) => {}
        Err(e) if matches!(e.kind, ErrorKind::NotFound) => {}
        Err(e) => return Err(e),
    }
    iam::delete(b, op, &role_name(op, name)).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    /// PROD-003
    #[test]
    fn prod003_hostile_sources_are_refused_and_the_buildspec_is_fixed() {
        let ok = parse_git(&format!("https://github.com/a/b.git#{SHA}:apps/web")).unwrap();
        assert_eq!(
            ok,
            Source::Git {
                url: "https://github.com/a/b.git".into(),
                commit: SHA.into(),
                subdir: "apps/web".into()
            }
        );
        for bad in [
            format!("http://github.com/a/b.git#{SHA}"),
            format!("https://user@github.com/a/b.git#{SHA}"),
            format!("https://github.com/a/b.git$(id)#{SHA}"),
            format!("https://github.com/a/b.git#{SHA}:../x"),
            format!("https://github.com/a/b.git#{SHA}:/etc"),
            format!("https://github.com/a/b.git#{SHA}:a;b"),
            "https://github.com/a/b.git#main".to_string(),
            "https://github.com/a/b.git".to_string(),
        ] {
            assert!(parse_git(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_role_may_only_push_to_its_repository() {
        let repo = Repo {
            name: "s0-x".into(),
            uri: "host/s0-x".into(),
            arn: concat!("arn:aws:ecr:us-east-1:", "000000000000", ":repository/s0-x").into(),
        };
        let p = policy(&repo, None);
        assert!(p.contains("log-group:/aws/codebuild/s0-x:*"));
        assert!(!p.contains("s3:GetObject"));
    }
}
