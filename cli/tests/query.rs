use std::{fs, process::Command};

#[test]
fn history_initializes_missing_and_empty_databases_for_both_modes() {
    let dir = tempfile::tempdir().unwrap();
    for (index, by) in ["total", "peer"].into_iter().enumerate() {
        for preexisting in [false, true] {
            let db = dir.path().join(format!("history-{index}-{preexisting}.db"));
            if preexisting {
                fs::File::create(&db).unwrap();
            }
            for _ in 0..2 {
                let output = Command::new(env!("CARGO_BIN_EXE_procnet"))
                    .args(["query", "--by", by])
                    .env("PROCNET_DB", &db)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{by}, {preexisting}: {output:?}");
                assert!(String::from_utf8_lossy(&output.stdout).contains("无数据"));
                assert!(fs::metadata(&db).unwrap().len() > 0);
            }
        }
    }
}

#[test]
fn query_handles_missing_values_and_timestamp_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("test.db");
    for last in ["-9223372036854775808", "9223372036854775807", "3600"] {
        for flag in ["--by", "--pid", "--top", "--last"] {
            let output = Command::new("timeout")
                .args(["5", env!("CARGO_BIN_EXE_procnet"), "query", "--last", last, flag])
                .env("PROCNET_DB", &database)
                .output()
                .unwrap();
            assert!(output.status.success(), "{last} {flag}: {output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("无数据"));
        }
    }
}
