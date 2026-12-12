//! Замена маленького JSON-файла без окна truncate/повреждения старой версии.

use std::path::Path;

/// temp уже записан в той же директории, старый target остаётся цел при ошибке.
pub fn replace(temp: &Path, target: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let source: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: оба буфера принадлежат вызову, NUL-terminated, Windows лишь читает их.
    let result = unsafe {
        MoveFileExW(source.as_ptr(), destination.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    };
    if result == 0 {
        return Err(format!("не заменить {} атомарно: {}", target.display(), std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_preserves_previous_bytes_and_then_commits_new_bytes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("project root")
            .join("target/dpi-atomic-file-test");
        std::fs::create_dir_all(&root).expect("test dir");
        let target = root.join("state.json");
        let temp = root.join("state.json.tmp");
        std::fs::write(&target, "old").expect("old fixture");
        std::fs::write(&temp, "new").expect("new fixture");
        assert_eq!(replace(&temp, &target), Ok(()));
        assert_eq!(std::fs::read_to_string(&target).expect("new bytes"), "new");
        std::fs::write(&temp, "next").expect("second fixture");
        assert_eq!(replace(&temp, &target), Ok(()));
        assert_eq!(std::fs::read_to_string(&target).expect("replaced bytes"), "next");
    }
}
