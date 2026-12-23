mod auth_profile;
mod framing;
mod path_gate;
mod redact;
mod sandbox;
mod target_gate;

pub use auth_profile::{
    AuthProfile, RoleCredential, delete_auth_profile, list_auth_profiles, load_auth_profile,
    load_auth_profile_with_passphrase, load_profile_into_vault, save_auth_profile,
    save_auth_profile_with_passphrase,
};
pub use framing::{frame_untrusted, fresh_nonce};
pub use path_gate::{confine_indexed, confine_path};
pub use redact::{
    is_env_file, is_secret_name, redact_body, redact_file_lines, redact_json, redact_secrets,
};
pub use sandbox::{
    AdmittedSandbox, TwinOutput, TwinSpec, admit_sandbox, build_sandbox_argv, build_tar_archive,
    git_diff_changed_files, has_local_image, local_image_id, run_twin,
};
pub(crate) use sandbox::{pipe_to_operator_program, run_operator_program};
pub use target_gate::{
    CredentialVault, ProbeRequest, RawExchange, ScopedTarget, admit_url, is_denied_ip,
    is_forbidden_header, send_probe, send_probe_with_roots,
};
