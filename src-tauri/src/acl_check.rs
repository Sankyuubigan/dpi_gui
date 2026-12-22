//! ACL-страховка (22.12.26): список команд приложения живёт в трёх местах —
//! `generate_handler!` (main.rs), `AppManifest::commands` (build.rs) и
//! `allow-*` (capabilities/default.json). Расхождение = команда молча
//! отклоняется Tauri ACL в рантайме (инцидент 22.12.26: переименование ячейки
//! «ничего не делает», потому что channel_rename не попал в build.rs/capabilities).
//! Тест падает при любом расхождении в любую сторону.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    fn manifest_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    /// Команды из `tauri::generate_handler![...]` (модульные префиксы срезаются).
    fn handler_commands() -> BTreeSet<String> {
        let src = std::fs::read_to_string(manifest_dir().join("src/main.rs"))
            .expect("прочитать src/main.rs");
        let start = src
            .find("tauri::generate_handler![")
            .expect("generate_handler! не найден в main.rs");
        let rest = &src[start..];
        let end = rest.find("])").expect("конец generate_handler! не найден");
        let block = &rest[..end];
        let mut out = BTreeSet::new();
        for line in block.lines().skip(1) {
            let line = line.split("//").next().unwrap_or("").trim();
            let name = line.trim_end_matches(',').trim();
            if name.is_empty() {
                continue;
            }
            let name = name.rsplit("::").next().unwrap_or(name);
            if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.insert(name.to_string());
            }
        }
        out
    }

    /// Команды из `AppManifest::new().commands(&[...])` в build.rs.
    fn build_commands() -> BTreeSet<String> {
        let src =
            std::fs::read_to_string(manifest_dir().join("build.rs")).expect("прочитать build.rs");
        let start = src
            .find("commands(&[")
            .expect("commands(&[...]) не найден в build.rs");
        let rest = &src[start..];
        let end = rest.find("]))").expect("конец commands(&[...]) не найден");
        let block = &rest[..end];
        let mut out = BTreeSet::new();
        for line in block.lines() {
            let line = line.split("//").next().unwrap_or("");
            if let Some(q) = line.find('"') {
                if let Some(q2) = line[q + 1..].find('"') {
                    out.insert(line[q + 1..q + 1 + q2].to_string());
                }
            }
        }
        out
    }

    /// Команды из `allow-*` в capabilities/default.json (дефисы → подчёркивания).
    fn capability_commands() -> BTreeSet<String> {
        let src = std::fs::read_to_string(manifest_dir().join("capabilities/default.json"))
            .expect("прочитать capabilities/default.json");
        let v: serde_json::Value =
            serde_json::from_str(&src).expect("capabilities/default.json — валидный JSON");
        let mut out = BTreeSet::new();
        for p in v["permissions"]
            .as_array()
            .expect("permissions — массив")
        {
            if let Some(s) = p.as_str() {
                if let Some(rest) = s.strip_prefix("allow-") {
                    out.insert(rest.replace('-', "_"));
                }
            }
        }
        out
    }

    #[test]
    fn acl_manifests_match_generate_handler() {
        let handler = handler_commands();
        let build = build_commands();
        let caps = capability_commands();
        assert!(
            !handler.is_empty(),
            "generate_handler пуст — парсер теста сломан"
        );
        let missing_in_build: Vec<_> = handler.difference(&build).cloned().collect();
        let extra_in_build: Vec<_> = build.difference(&handler).cloned().collect();
        let missing_in_caps: Vec<_> = handler.difference(&caps).cloned().collect();
        let extra_in_caps: Vec<_> = caps.difference(&handler).cloned().collect();
        assert!(
            missing_in_build.is_empty(),
            "команды есть в generate_handler, но НЕТ в build.rs (ACL откажет): {:?}",
            missing_in_build
        );
        assert!(
            extra_in_build.is_empty(),
            "команды есть в build.rs, но НЕТ в generate_handler (мёртвые): {:?}",
            extra_in_build
        );
        assert!(
            missing_in_caps.is_empty(),
            "команды есть в generate_handler, но НЕТ allow-* в capabilities: {:?}",
            missing_in_caps
        );
        assert!(
            extra_in_caps.is_empty(),
            "allow-* в capabilities без команды в generate_handler: {:?}",
            extra_in_caps
        );
    }
}
