use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

fn invoke(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_procnet"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .output()
        .unwrap()
}

#[test]
fn supported_source_keys_round_trip_mask_remove_and_reject_unknown_sources() {
    for source in ["ipinfo", "iplocate", "ipip", "ipfo"] {
        let home = tempfile::tempdir().unwrap();
        assert!(!invoke(home.path(), &["config", "test", source]).status.success());
        let token = format!("fixture-{source}-secret");
        let set = invoke(home.path(), &["config", "set", source, &token]);
        assert!(set.status.success(), "{source}: {set:?}");

        let config = home.path().join(".config/procnet/config.toml");
        let contents = std::fs::read_to_string(&config).unwrap();
        assert!(contents.contains(&format!("{source} = \"{token}\"")));
        assert_eq!(config.metadata().unwrap().permissions().mode() & 0o777, 0o600);

        let listed = invoke(home.path(), &["config", "list"]);
        assert!(listed.status.success(), "{source}: {listed:?}");
        let output = String::from_utf8(listed.stdout).unwrap();
        assert!(output.contains(&format!("{source:<10} fixt****")));
        assert!(!output.contains(&token));

        let removed = invoke(home.path(), &["config", "rm", source]);
        assert!(removed.status.success(), "{source}: {removed:?}");
        assert!(std::fs::read_to_string(&config).unwrap().trim().is_empty());
        assert!(!invoke(home.path(), &["config", "test", source]).status.success());
    }

    let home = tempfile::tempdir().unwrap();
    let sources = ["ipinfo", "iplocate", "ipip", "ipfo"];
    for (index, source) in sources.into_iter().enumerate() {
        let key = format!("provider-key-{index}");
        let result = invoke(home.path(), &["config", "set", source, &key]);
        assert!(result.status.success(), "{source}: {result:?}");
    }
    let path = home.path().join(".config/procnet/config.toml");
    let contents = std::fs::read_to_string(path).unwrap();
    for (index, source) in sources.into_iter().enumerate() {
        assert!(contents.contains(&format!("{source} = \"provider-key-{index}\"")));
    }

    for invalid in ["", "unknown", "IPINFO"] {
        let home = tempfile::tempdir().unwrap();
        let result = invoke(home.path(), &["config", "set", invalid, "fixture"]);
        assert!(!result.status.success(), "{invalid:?}");
        assert!(!home.path().join(".config/procnet/config.toml").exists());
    }
}
