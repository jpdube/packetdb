use anyhow::Result;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use dblib::config::CONFIG;

pub fn clean_indexes() {
    clean_index();
    clean_proto_index();
}

pub fn clean_proto_index() {
    let paths: Vec<_> = fs::read_dir(&CONFIG.proto_index_path)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    for path in paths {
        println!("Deleting: {:?}", path.path());
        fs::remove_dir_all(path.path()).unwrap();
    }
}

pub fn clean_index() {
    let paths: Vec<_> = fs::read_dir(&CONFIG.index_path)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    for path in paths {
        println!("Deleting: {:?}", path.path());
        fs::remove_file(path.path()).unwrap();
    }
}

pub fn proto_index_filename(file_id: u32, proto_id: u32) -> String {
    format!(
        "{}/{}_{:x}.pidx",
        &CONFIG.proto_index_path, file_id, proto_id
    )
}

pub fn index_filename(file_id: u32) -> String {
    format!("{}/{}.pidx", &CONFIG.index_path, file_id)
}

pub fn path_exists(path_name: &str) -> bool {
    let path = Path::new(path_name);
    path.exists() && path.is_dir()
}

pub fn create_path(path_name: &str) -> Result<()> {
    if !path_exists(path_name) {
        fs::create_dir(path_name)?;
    }
    Ok(())
}

pub fn proto_index_list() -> Vec<String> {
    let mut result: Vec<String> = Vec::new();

    let mut paths: Vec<_> = fs::read_dir(&CONFIG.index_path)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    paths.sort_by_key(|dir| {
        std::fs::Metadata::created(&dir.metadata().unwrap())
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    });
    for path in paths {
        println!(
            "Name: {} -> {:?}",
            path.path().display(),
            std::fs::Metadata::created(&path.metadata().unwrap())
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        result.push(path.file_name().into_string().unwrap());
    }

    result
}
