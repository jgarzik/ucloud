//! Ulti-cloud Cluster Distribution schema, TUF/Sigstore trust verifier, and
//! declarative dependency solver.

pub mod error;
pub mod schema;
pub mod sigstore;
pub mod solver;
pub mod trust;
pub mod version;

pub use error::DistroError;
pub use schema::{
    default_official_source, Advisory, AdvisorySeverity, ArtifactFormat,
    ArtifactRef, Channel, DistroRelease, DistroSource, DistroSourceState,
    DrainPolicy, OsPackageSpec, PackageDriver, PackageIndex, PackagePriority,
    PackageReleaseEntry, PackageSpec, StepPolicy, TargetScope, TrustPolicy,
    VersionConstraint, YankedVersion, OFFICIAL_DISTRO_BASE_URL,
    OFFICIAL_DISTRO_REPO, OFFICIAL_PUBLISH_WORKFLOW, SCHEMA_VERSION,
};
pub use sigstore::{
    default_sigstore_trusted_root, SigstoreBundle, SigstoreTrustedRoot,
    VerifiedSigstoreIdentity,
};
pub use solver::{
    combine_source_releases, merge_sources, phased_bucket, solve_plan,
    ClusterPackageState, InstalledPackageInfo, MergedPackageEntry,
    PhasedPolicy, PlannedPhase, SolveMode, SolvePlan,
};
pub use trust::{
    sign_release_dual_key, validate_safe_relative_filename,
    verify_release_and_index, verify_release_only, ReleaseSignature,
    VerifiedArchive, VerifyOptions,
};
pub use version::{
    compare_versions, parse_major_minor, parse_version, satisfies_constraint,
    ParsedVersion,
};
