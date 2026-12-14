//! Compile-only проверка production-выражений настоящей WinDivert.dll.
//! Тест не открывает handle и не вызывает capture/recv/send/команду службы.

use super::{load_syms_from, Syms, LAYER_NETWORK};
use std::ffi::CString;
use std::path::{Path, PathBuf};

fn compile_network_filter(syms: &Syms, filter: &str) -> Result<(), String> {
    let c_filter = CString::new(filter).map_err(|_| "test filter содержит NUL".to_string())?;
    let mut error_string = std::ptr::null();
    let mut error_position = 0_u32;
    // SAFETY: таблица символов и DLL живут до конца процесса. object=null допустим
    // по документации; буферов пакетов и перехваченного handle здесь нет.
    let ok = unsafe {
        (syms.compile_filter)(
            c_filter.as_ptr(),
            LAYER_NETWORK,
            std::ptr::null_mut(),
            0,
            &mut error_string,
            &mut error_position,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let error = if error_string.is_null() {
        "DLL не вернула текст ошибки".to_string()
    } else {
        // SAFETY: DLL отдаёт NUL-terminated global static string, освобождать нельзя.
        unsafe { std::ffi::CStr::from_ptr(error_string) }.to_string_lossy().into_owned()
    };
    Err(format!("position={error_position}; {error}"))
}

fn test_syms() -> Syms {
    // 09-Q8: env приоритетнее; без него — fallback на DLL из бандла
    // (crate::process::get_bin_dir). Раньше без env тест паниковал сразу,
    // хотя DLL рядом в bin/ лежала.
    let env_path = std::env::var_os("DPI_GUI_TEST_WINDIVERT_DLL").map(PathBuf::from);
    let bin_path = crate::process::get_bin_dir().ok().map(|d| d.join("WinDivert.dll"));
    let path = match (&env_path, &bin_path) {
        (Some(p), _) if p.is_file() => p.clone(),
        (_, Some(p)) if p.is_file() => p.clone(),
        _ => panic!(
            "test WinDivert.dll не найдена (env DPI_GUI_TEST_WINDIVERT_DLL={:?}, bin={:?})",
            env_path.as_ref().map(|p| p.display().to_string()),
            bin_path.as_ref().map(|p| p.display().to_string()),
        ),
    };
    assert!(path.is_file(), "test WinDivert.dll не существует: {}", path.display());
    load_syms_from(Path::new(&path)).unwrap_or_else(|error| {
        panic!("не удалось загрузить test WinDivert.dll {}: {error}", path.display())
    })
}

#[test]
fn exact_active_inactive_and_scoped_filters_compile_without_opening_capture() {
    let syms = test_syms();
    for (name, filter) in [
        ("inactive", crate::app_capture::network_filter_for_pool_state(false)),
        ("active", crate::app_capture::network_filter_for_pool_state(true)),
        ("scoped", crate::dpi_direct::windivert_filter()),
    ] {
        compile_network_filter(&syms, &filter).unwrap_or_else(|error| {
            panic!("WinDivertHelperCompileFilter отклонил {name}: {error}; filter={filter}")
        });
    }
}

#[test]
fn old_compound_not_and_bang_are_rejected_with_position_and_message() {
    let syms = test_syms();
    let base = crate::app_capture::network_filter_for_pool_state(false);
    let scoped = crate::dpi_direct::windivert_filter();
    for negation in ["not", "!"] {
        let invalid = format!("{base} and {negation} ({scoped})");
        let error = compile_network_filter(&syms, &invalid)
            .expect_err("прежний compound-not не должен проходить компиляцию");
        assert!(error.contains("position="), "{error}");
        assert!(error.contains("Filter expression parse error"), "{error}");
    }
}
