#![cfg(target_os = "linux")]

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const OTHER_SETTING: &str = "ipinfo = \"fixture-key\"\n";
const LEGACY_TOKEN: &str = "fixture-legacy-token";
const RECREATED_TOKEN: &str = "fixture-recreated-token";

struct Fixture {
    home: tempfile::TempDir,
    config_dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let config_dir = home.path().join("xdg/procnet");
        fs::create_dir_all(&config_dir).unwrap();
        Self { home, config_dir }
    }

    fn config(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    fn write_legacy(&self, token: Option<&str>) -> String {
        let mut contents = OTHER_SETTING.to_owned();
        if let Some(token) = token {
            contents.push_str(&format!("api_token = \"{token}\"\n"));
        }
        fs::write(self.config(), &contents).unwrap();
        contents
    }

    fn run(&self, args: &[&str], database: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_procnet"));
        command
            .env_clear()
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.config_dir.parent().unwrap())
            .args(args);
        if let Some(database) = database {
            command.env("PROCNET_DB", database);
        }
        command.output().unwrap()
    }

    fn assert_config(&self, expected: &str) {
        assert_eq!(fs::read_to_string(self.config()).unwrap(), expected);
    }

    fn assert_private(&self, path: &Path, mode: u32) {
        let metadata = fs::metadata(path).unwrap();
        assert_eq!(metadata.mode() & 0o777, mode, "{}", path.display());
        assert_eq!(
            metadata.uid(),
            fs::metadata(self.home.path()).unwrap().uid(),
            "{}",
            path.display()
        );
    }
}

#[track_caller]
fn assert_show(output: Output, expected: Option<&str>) {
    if let Some(token) = expected {
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout.as_slice(), format!("{token}\n").as_bytes());
    } else {
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("尚未生成 token"),
            "{output:?}"
        );
    }
}

#[test]
fn default_api_dispatch_reaches_the_same_database_validation_as_explicit_serve() {
    let fixture = Fixture::new();
    let invalid_db = fixture.home.path();
    let explicit = fixture.run(&["api", "serve"], Some(invalid_db));
    assert_eq!(explicit.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&explicit.stderr).contains("SQLite"));
    let implicit = fixture.run(&["api"], Some(invalid_db));
    assert_eq!(implicit.status.code(), explicit.status.code());
    assert_eq!(implicit.stderr, explicit.stderr);
    assert_eq!(implicit.stdout, explicit.stdout);
}

#[test]
fn legacy_migration_distinguishes_missing_present_and_blank_tokens() {
    for (legacy, expected, after_recreation) in [
        (None, None, Some(RECREATED_TOKEN)),
        (Some(LEGACY_TOKEN), Some(LEGACY_TOKEN), Some(LEGACY_TOKEN)),
        (Some(""), None, None),
        (Some("   "), None, None),
    ] {
        let fixture = Fixture::new();
        fixture.write_legacy(legacy);
        assert_show(fixture.run(&["api", "token", "show"], None), expected);
        fixture.assert_config(OTHER_SETTING);

        fixture.write_legacy(Some(RECREATED_TOKEN));
        assert_show(fixture.run(&["token", "show"], None), after_recreation);
    }
}

#[test]
fn revocation_survives_recreation_of_legacy_config() {
    for revoke in [&["token", "delete"][..], &["api", "token", "revoke"][..]] {
        let fixture = Fixture::new();
        fixture.write_legacy(Some(LEGACY_TOKEN));
        assert_show(fixture.run(&["token", "show"], None), Some(LEGACY_TOKEN));

        let output = fixture.run(revoke, None);
        assert!(output.status.success(), "{output:?}");
        let recreated = fixture.write_legacy(Some(RECREATED_TOKEN));
        assert_show(fixture.run(&["api", "token", "show"], None), None);
        fixture.assert_config(&recreated);
    }
}

#[test]
fn explicit_database_does_not_import_or_clean_global_config() {
    let fixture = Fixture::new();
    let legacy = fixture.write_legacy(Some(LEGACY_TOKEN));
    let explicit = fixture.home.path().join("explicit.db");

    assert_show(fixture.run(&["token", "show"], Some(&explicit)), None);
    fixture.assert_config(&legacy);
    let output = fixture.run(&["token", "revoke"], Some(&explicit));
    assert!(output.status.success(), "{output:?}");
    fixture.assert_config(&legacy);
    assert!(explicit.is_file());
    assert!(!fixture.config_dir.join("procnet.db").exists());

    assert_show(fixture.run(&["token", "show"], None), Some(LEGACY_TOKEN));
    assert_show(fixture.run(&["token", "show"], Some(&explicit)), None);
}

#[test]
fn corrupt_legacy_config_allows_sqlite_show_and_revoke_with_private_permissions() {
    let fixture = Fixture::new();
    fixture.write_legacy(Some(LEGACY_TOKEN));
    assert_show(fixture.run(&["token", "show"], None), Some(LEGACY_TOKEN));
    fixture.assert_private(&fixture.config(), 0o600);

    let database = fixture.config_dir.join("procnet.db");
    fixture.assert_private(&database, 0o600);
    fixture.assert_private(&fixture.config_dir, 0o700);
    fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&fixture.config_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let corrupt = "api_token = [\"fixture-invalid\"\n";
    fs::write(fixture.config(), corrupt).unwrap();
    assert_show(
        fixture.run(&["api", "token", "show"], None),
        Some(LEGACY_TOKEN),
    );
    fixture.assert_private(&database, 0o600);
    fixture.assert_private(&fixture.config_dir, 0o700);

    let output = fixture.run(&["token", "revoke"], None);
    assert!(output.status.success(), "{output:?}");
    fixture.assert_config(corrupt);
    assert_show(fixture.run(&["token", "show"], None), None);
}
