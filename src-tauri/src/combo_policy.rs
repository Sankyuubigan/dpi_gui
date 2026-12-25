//! Чистая политика `combo`-канала: sticky-fallback по списку участников,
//! карантин с эскалацией и честное объяснение недоступности.
//!
//! Модуль без I/O, `tauri` и глобальных синглтонов: время и живость портов
//! инжектируются снаружи, поэтому правила полностью покрываются unit-тестами.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

pub const REP_OK: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

const TUNNEL_FAIL_WINDOW_MS: u64 = 30_000;
const HOST_UNREACHABLE_WINDOW_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConfig {
    pub member_down_base_ms: u64,
    pub member_down_cap_ms: u64,
    pub tunnel_fail_base_ms: u64,
    pub tunnel_fail_cap_ms: u64,
    pub tunnel_fail_threshold: usize,
    pub tunnel_fail_distinct_hosts: usize,
    pub host_unreachable_threshold: usize,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            member_down_base_ms: 10_000,
            member_down_cap_ms: 60_000,
            tunnel_fail_base_ms: 15_000,
            tunnel_fail_cap_ms: 120_000,
            tunnel_fail_threshold: 3,
            tunnel_fail_distinct_hosts: 2,
            host_unreachable_threshold: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    MemberDown,
    TunnelFailure,
    TargetOrPolicyReject,
}

impl FailureClass {
    pub fn label(self) -> &'static str {
        match self {
            FailureClass::MemberDown => "MemberDown",
            FailureClass::TunnelFailure => "TunnelFailure",
            FailureClass::TargetOrPolicyReject => "TargetOrPolicyReject",
        }
    }
}

impl fmt::Display for FailureClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// К какому классу относится ответ upstream SOCKS5 до отправки `REP=0x00` клиенту.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyDisposition {
    Success,
    TunnelFailure,
    HostUnreachable,
    TargetReject,
}

pub fn classify_reply(rep: u8) -> ReplyDisposition {
    match rep {
        REP_OK => ReplyDisposition::Success,
        REP_GENERAL_FAILURE | REP_NETWORK_UNREACHABLE | REP_TTL_EXPIRED => {
            ReplyDisposition::TunnelFailure
        }
        REP_HOST_UNREACHABLE => ReplyDisposition::HostUnreachable,
        REP_NOT_ALLOWED | REP_CONNECTION_REFUSED | REP_COMMAND_NOT_SUPPORTED
        | REP_ADDRESS_NOT_SUPPORTED => ReplyDisposition::TargetReject,
        _ => ReplyDisposition::TargetReject,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    Universal,
    Dpi,
    Combo,
}

/// Проверка состава combo: непустой, без дублей, без вложенности, только
/// универсальные туннели (DPI не является универсальным каналом).
pub fn validate_combo_members(
    members: &[String],
    resolve: impl Fn(&str) -> Option<MemberKind>,
) -> Result<(), String> {
    if members.is_empty() {
        return Err("combo: список участников пуст".to_string());
    }
    let mut seen = HashSet::new();
    for id in members {
        if id.trim().is_empty() {
            return Err("combo: пустой id участника".to_string());
        }
        if !seen.insert(id.as_str()) {
            return Err(format!("combo: участник «{id}» указан дважды"));
        }
        match resolve(id) {
            None => return Err(format!("combo: неизвестный участник «{id}»")),
            Some(MemberKind::Combo) => {
                return Err(format!(
                    "combo: вложенный combo «{id}» запрещён (только один уровень)"
                ))
            }
            Some(MemberKind::Dpi) => {
                return Err(format!(
                    "combo: участник «{id}» — DPI-канал (HostlistDesync), не универсальный туннель"
                ))
            }
            Some(MemberKind::Universal) => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome<'a> {
    Success,
    MemberDown,
    TunnelFailure,
    TargetReject { rep: u8, host: &'a str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub member_id: String,
    pub port: u16,
    pub degraded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedMember {
    pub member_id: String,
    pub reason: String,
    pub class: Option<FailureClass>,
}

#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub attempts: Vec<Candidate>,
    pub skipped: Vec<SkippedMember>,
}

#[derive(Debug, Clone)]
struct MemberState {
    quarantined_until_ms: u64,
    quarantine_class: Option<FailureClass>,
    down_streak: u32,
    tunnel_streak: u32,
    tunnel_failures: VecDeque<(String, u64)>,
    host_unreachable: VecDeque<(String, u64)>,
    last_failure_ms: Option<u64>,
    last_success_ms: Option<u64>,
}

impl Default for MemberState {
    fn default() -> Self {
        Self {
            quarantined_until_ms: 0,
            quarantine_class: None,
            down_streak: 0,
            tunnel_streak: 0,
            tunnel_failures: VecDeque::new(),
            host_unreachable: VecDeque::new(),
            last_failure_ms: None,
            last_success_ms: None,
        }
    }
}

impl MemberState {
    fn clear_failures(&mut self) {
        self.quarantined_until_ms = 0;
        self.quarantine_class = None;
        self.down_streak = 0;
        self.tunnel_streak = 0;
        self.tunnel_failures.clear();
        self.host_unreachable.clear();
    }

    fn prune(&mut self, now_ms: u64) {
        while let Some((_, ts)) = self.tunnel_failures.front() {
            if now_ms.saturating_sub(*ts) > TUNNEL_FAIL_WINDOW_MS {
                self.tunnel_failures.pop_front();
            } else {
                break;
            }
        }
        while let Some((_, ts)) = self.host_unreachable.front() {
            if now_ms.saturating_sub(*ts) > HOST_UNREACHABLE_WINDOW_MS {
                self.host_unreachable.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_quarantined(&self, now_ms: u64) -> bool {
        now_ms < self.quarantined_until_ms
    }

    fn remaining_secs(&self, now_ms: u64) -> u64 {
        self.quarantined_until_ms
            .saturating_sub(now_ms)
            .div_ceil(1000)
    }
}

#[derive(Debug, Clone)]
pub struct ComboPolicy {
    members: Vec<String>,
    states: HashMap<String, MemberState>,
    config: PolicyConfig,
}

impl ComboPolicy {
    pub fn new(members: Vec<String>, config: PolicyConfig) -> Self {
        let states = members
            .iter()
            .map(|m| (m.clone(), MemberState::default()))
            .collect();
        Self {
            members,
            states,
            config,
        }
    }

    pub fn members(&self) -> &[String] {
        &self.members
    }

    /// Hot-update состава: порядок меняется для новых соединений, состояние
    /// оставшихся участников сохраняется, состояние удалённых вычищается.
    pub fn set_members(&mut self, members: Vec<String>) {
        let keep: HashSet<&str> = members.iter().map(String::as_str).collect();
        self.states.retain(|id, _| keep.contains(id.as_str()));
        for id in &members {
            self.states
                .entry(id.clone())
                .or_insert_with(MemberState::default);
        }
        self.members = members;
    }

    pub fn config(&self) -> PolicyConfig {
        self.config
    }

    /// Порядок попыток для нового соединения: строго по `members`, без
    /// мутации исходного порядка. Выключенные и карантинные пропускаются;
    /// `health_hint=true` (деградация) мягко понижает участника в конец.
    pub fn select(
        &self,
        now_ms: u64,
        live_port: impl Fn(&str) -> Option<u16>,
        health_hint: Option<&(dyn Fn(&str) -> bool + Send + Sync)>,
    ) -> Selection {
        let mut attempts = Vec::new();
        let mut degraded = Vec::new();
        let mut skipped = Vec::new();
        for id in &self.members {
            let Some(port) = live_port(id) else {
                skipped.push(SkippedMember {
                    member_id: id.clone(),
                    reason: "остановлен".to_string(),
                    class: None,
                });
                continue;
            };
            if let Some(state) = self.states.get(id) {
                if state.is_quarantined(now_ms) {
                    let class = state.quarantine_class.unwrap_or(FailureClass::MemberDown);
                    skipped.push(SkippedMember {
                        member_id: id.clone(),
                        reason: format!(
                            "карантин {class}, осталось {} с",
                            state.remaining_secs(now_ms)
                        ),
                        class: Some(class),
                    });
                    continue;
                }
            }
            let candidate = Candidate {
                member_id: id.clone(),
                port,
                degraded: false,
            };
            let is_degraded = health_hint.map(|hint| hint(id)).unwrap_or(false);
            if is_degraded {
                degraded.push(Candidate {
                    degraded: true,
                    ..candidate
                });
            } else {
                attempts.push(candidate);
            }
        }
        attempts.extend(degraded);
        Selection { attempts, skipped }
    }

    /// Записать результат попытки. Вызывать только для реально опрошенного
    /// живого участника до `REP=0x00` клиенту.
    pub fn record(
        &mut self,
        member_id: &str,
        target_host: &str,
        outcome: AttemptOutcome<'_>,
        now_ms: u64,
    ) {
        let cfg = self.config;
        let Some(state) = self.states.get_mut(member_id) else {
            return;
        };
        match outcome {
            AttemptOutcome::Success => {
                state.clear_failures();
                state.last_success_ms = Some(now_ms);
            }
            AttemptOutcome::MemberDown => {
                state.last_failure_ms = Some(now_ms);
                let duration = cfg
                    .member_down_base_ms
                    .saturating_mul(1u64 << state.down_streak.min(20))
                    .min(cfg.member_down_cap_ms);
                state.down_streak = state.down_streak.saturating_add(1);
                state.quarantined_until_ms = now_ms.saturating_add(duration);
                state.quarantine_class = Some(FailureClass::MemberDown);
            }
            AttemptOutcome::TunnelFailure => {
                self.record_tunnel_failure(member_id, target_host, now_ms);
            }
            AttemptOutcome::TargetReject { rep, host } => {
                let mut quarantine_host_unreachable = false;
                if classify_reply(rep) == ReplyDisposition::HostUnreachable {
                    state.last_failure_ms = Some(now_ms);
                    state.prune(now_ms);
                    state.host_unreachable.push_back((host.to_string(), now_ms));
                    let distinct: HashSet<&str> =
                        state.host_unreachable.iter().map(|(h, _)| h.as_str()).collect();
                    let has_recent_success = state
                        .last_success_ms
                        .map(|ts| now_ms.saturating_sub(ts) <= HOST_UNREACHABLE_WINDOW_MS)
                        .unwrap_or(false);
                    if distinct.len() >= cfg.host_unreachable_threshold
                        && !has_recent_success
                        && !(state.is_quarantined(now_ms)
                            && state.quarantine_class == Some(FailureClass::TunnelFailure))
                    {
                        quarantine_host_unreachable = true;
                    }
                }
                if quarantine_host_unreachable {
                    self.quarantine_tunnel(member_id, now_ms);
                }
            }
        }
    }

    fn quarantine_tunnel(&mut self, member_id: &str, now_ms: u64) {
        let cfg = self.config;
        if let Some(state) = self.states.get_mut(member_id) {
            let duration = cfg
                .tunnel_fail_base_ms
                .saturating_mul(1u64 << state.tunnel_streak.min(20))
                .min(cfg.tunnel_fail_cap_ms);
            state.tunnel_streak = state.tunnel_streak.saturating_add(1);
            state.quarantined_until_ms = now_ms.saturating_add(duration);
            state.quarantine_class = Some(FailureClass::TunnelFailure);
        }
    }

    fn record_tunnel_failure(&mut self, member_id: &str, target_host: &str, now_ms: u64) {
        let cfg = self.config;
        let mut should_quarantine = false;
        if let Some(state) = self.states.get_mut(member_id) {
            if state.is_quarantined(now_ms)
                && state.quarantine_class == Some(FailureClass::TunnelFailure)
            {
                return;
            }
            state.last_failure_ms = Some(now_ms);
            state.prune(now_ms);
            state
                .tunnel_failures
                .push_back((target_host.to_string(), now_ms));
            let distinct: HashSet<&str> = state
                .tunnel_failures
                .iter()
                .map(|(h, _)| h.as_str())
                .collect();
            if state.tunnel_failures.len() >= cfg.tunnel_fail_threshold
                && distinct.len() >= cfg.tunnel_fail_distinct_hosts
            {
                should_quarantine = true;
            }
        }
        if should_quarantine {
            self.quarantine_tunnel(member_id, now_ms);
        }
    }

    /// Ответ клиенту, когда попыток не осталось: последний REP цели, если
    /// живые участники ответили отказом цели, иначе `REP_NETWORK_UNREACHABLE`.
    pub fn exhausted_reply(&self, last_target_reject_rep: Option<u8>) -> u8 {
        last_target_reject_rep.unwrap_or(REP_NETWORK_UNREACHABLE)
    }

    /// Человекочитаемые причины по каждому участнику для логов/ошибок.
    pub fn unavailable_details(
        &self,
        now_ms: u64,
        live_port: impl Fn(&str) -> Option<u16>,
    ) -> Vec<String> {
        let mut out = Vec::with_capacity(self.members.len());
        for id in &self.members {
            if live_port(id).is_none() {
                out.push(format!("{id}: остановлен"));
                continue;
            }
            if let Some(state) = self.states.get(id) {
                if state.is_quarantined(now_ms) {
                    let class = state.quarantine_class.unwrap_or(FailureClass::MemberDown);
                    out.push(format!(
                        "{id}: карантин {class}, осталось {} с",
                        state.remaining_secs(now_ms)
                    ));
                    continue;
                }
            }
            out.push(format!("{id}: доступен"));
        }
        out
    }

    #[cfg(test)]
    fn quarantine_until(&self, member_id: &str) -> Option<u64> {
        self.states
            .get(member_id)
            .and_then(|s| (s.quarantined_until_ms > 0).then_some(s.quarantined_until_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(members: &[&str]) -> ComboPolicy {
        ComboPolicy::new(
            members.iter().map(|s| s.to_string()).collect(),
            PolicyConfig::default(),
        )
    }

    fn port_of(id: &str) -> Option<u16> {
        match id {
            "paid" => Some(7900),
            "wg" => Some(7901),
            "pawg" => Some(7902),
            _ => None,
        }
    }

    #[test]
    fn sticky_order_is_preserved() {
        let p = policy(&["paid", "wg", "pawg"]);
        let sel = p.select(0, port_of, None);
        assert_eq!(
            sel.attempts.iter().map(|c| c.member_id.as_str()).collect::<Vec<_>>(),
            vec!["paid", "wg", "pawg"]
        );
        assert!(sel.skipped.is_empty());
    }

    #[test]
    fn stopped_member_is_skipped_without_quarantine() {
        let mut p = policy(&["paid", "wg"]);
        let sel = p.select(0, |id| if id == "paid" { None } else { port_of(id) }, None);
        assert_eq!(sel.attempts.len(), 1);
        assert_eq!(sel.attempts[0].member_id, "wg");
        assert_eq!(sel.skipped[0].member_id, "paid");
        assert_eq!(sel.skipped[0].reason, "остановлен");
        assert!(p.quarantine_until("paid").is_none());
    }

    #[test]
    fn member_down_escalates_10_20_40_60_and_caps() {
        let mut p = policy(&["paid", "wg"]);
        let mut now = 0u64;
        for (idx, expected) in [10_000u64, 20_000, 40_000, 60_000, 60_000].into_iter().enumerate() {
            p.record("paid", "example.com", AttemptOutcome::MemberDown, now);
            let until = p.quarantine_until("paid").unwrap();
            assert_eq!(until - now, expected, "step {idx}");
            assert!(p.select(now, port_of, None).attempts.iter().all(|c| c.member_id != "paid"));
            now = until + 1;
        }
    }

    #[test]
    fn tunnel_failure_requires_threshold_and_distinct_hosts() {
        let mut p = policy(&["paid", "wg"]);
        // один и тот же хост трижды — не карантин (сломанный URL не виноват VPN)
        for _ in 0..4 {
            p.record(
                "paid",
                "bad.example",
                AttemptOutcome::TunnelFailure,
                0,
            );
        }
        assert!(p.quarantine_until("paid").is_none());

        // три отказа по разным хостам (>=2 разных) за 30 с — карантин 15 с
        let mut p = policy(&["paid", "wg"]);
        p.record("paid", "a.example", AttemptOutcome::TunnelFailure, 0);
        p.record("paid", "b.example", AttemptOutcome::TunnelFailure, 1_000);
        assert!(p.quarantine_until("paid").is_none());
        p.record("paid", "a.example", AttemptOutcome::TunnelFailure, 2_000);
        assert_eq!(p.quarantine_until("paid"), Some(17_000));
    }

    #[test]
    fn tunnel_failure_window_forgets_old_failures() {
        let mut p = policy(&["paid", "wg"]);
        p.record("paid", "a.example", AttemptOutcome::TunnelFailure, 0);
        p.record("paid", "b.example", AttemptOutcome::TunnelFailure, 1_000);
        p.record("paid", "a.example", AttemptOutcome::TunnelFailure, 40_000);
        assert!(p.quarantine_until("paid").is_none());
    }

    #[test]
    fn tunnel_failure_escalates_15_30_60_120_cap() {
        let mut p = policy(&["paid", "wg"]);
        let mut now = 0u64;
        for expected in [15_000u64, 30_000, 60_000, 120_000, 120_000] {
            for host in ["a.example", "b.example", "a.example"] {
                p.record("paid", host, AttemptOutcome::TunnelFailure, now);
            }
            let until = p.quarantine_until("paid").unwrap();
            assert_eq!(until - now, expected);
            now = until + 1;
        }
    }

    #[test]
    fn single_target_rejects_do_not_quarantine() {
        for rep in [REP_NOT_ALLOWED, REP_CONNECTION_REFUSED, REP_ADDRESS_NOT_SUPPORTED] {
            let mut p = policy(&["paid", "wg"]);
            for i in 0..10 {
                p.record(
                    "paid",
                    "site.example",
                    AttemptOutcome::TargetReject { rep, host: "site.example" },
                    0,
                );
                assert!(p.quarantine_until("paid").is_none(), "rep {rep} step {i}");
                assert_eq!(
                    p.select(0, port_of, None).attempts[0].member_id,
                    "paid",
                    "rep {rep} must stay sticky"
                );
            }
        }
    }

    #[test]
    fn host_unreachable_quarantines_only_after_five_distinct_hosts_without_success() {
        let mut p = policy(&["paid", "wg"]);
        let hosts = ["a", "b", "c", "d", "e"];
        for (i, h) in hosts[..4].iter().enumerate() {
            p.record(
                "paid",
                h,
                AttemptOutcome::TargetReject { rep: REP_HOST_UNREACHABLE, host: h },
                i as u64 * 1000,
            );
            assert!(p.quarantine_until("paid").is_none());
        }
        p.record(
            "paid",
            "e",
            AttemptOutcome::TargetReject { rep: REP_HOST_UNREACHABLE, host: "e" },
            4_000,
        );
        assert_eq!(p.quarantine_until("paid"), Some(4_000 + 15_000));
    }

    #[test]
    fn success_resets_streak_and_quarantine() {
        let mut p = policy(&["paid", "wg"]);
        p.record("paid", "a", AttemptOutcome::MemberDown, 0);
        assert!(p.quarantine_until("paid").is_some());
        p.record("paid", "a", AttemptOutcome::Success, 1_000);
        assert!(p.quarantine_until("paid").is_none());
        p.record("paid", "a", AttemptOutcome::MemberDown, 2_000);
        assert_eq!(p.quarantine_until("paid"), Some(12_000));
    }

    #[test]
    fn all_quarantined_gives_honest_details_and_reply() {
        let mut p = policy(&["paid", "wg"]);
        p.record("paid", "a", AttemptOutcome::MemberDown, 0);
        p.record("wg", "a", AttemptOutcome::MemberDown, 0);
        let sel = p.select(1_000, port_of, None);
        assert!(sel.attempts.is_empty());
        let details = p.unavailable_details(1_000, port_of);
        assert!(details[0].contains("карантин MemberDown"));
        assert!(details[0].contains("9 с"));
        assert_eq!(p.exhausted_reply(None), REP_NETWORK_UNREACHABLE);
        assert_eq!(p.exhausted_reply(Some(REP_CONNECTION_REFUSED)), REP_CONNECTION_REFUSED);
    }

    #[test]
    fn health_hint_deprioritizes_without_blocking() {
        let p = policy(&["paid", "wg"]);
        let degraded = |id: &str| id == "paid";
        let sel = p.select(0, port_of, Some(&degraded));
        assert_eq!(
            sel.attempts.iter().map(|c| c.member_id.as_str()).collect::<Vec<_>>(),
            vec!["wg", "paid"]
        );
        assert!(sel.attempts[1].degraded);
        // исходный порядок не мутирован
        assert_eq!(p.members(), ["paid", "wg"]);
    }

    #[test]
    fn validate_members_rejects_bad_compositions() {
        let resolve = |id: &str| match id {
            "paid" | "wg" => Some(MemberKind::Universal),
            "dpi" => Some(MemberKind::Dpi),
            "combo2" => Some(MemberKind::Combo),
            _ => None,
        };
        assert!(validate_combo_members(&[], resolve).is_err());
        assert!(validate_combo_members(&["".into()], resolve).is_err());
        assert!(validate_combo_members(&["paid".into(), "paid".into()], resolve).is_err());
        assert!(validate_combo_members(&["unknown".into()], resolve).is_err());
        assert!(validate_combo_members(&["dpi".into()], resolve).is_err());
        assert!(validate_combo_members(&["combo2".into()], resolve).is_err());
        assert!(validate_combo_members(&["paid".into(), "wg".into()], resolve).is_ok());
    }

    #[test]
    fn hot_update_keeps_state_of_remaining_and_drops_removed() {
        let mut p = policy(&["paid", "wg"]);
        p.record("paid", "a", AttemptOutcome::MemberDown, 0);
        p.set_members(vec!["wg".into(), "pawg".into()]);
        assert!(p.quarantine_until("paid").is_none());
        assert_eq!(p.members(), ["wg", "pawg"]);
        assert!(p.states.contains_key("wg"));
        assert!(!p.states.contains_key("paid"));
    }
}
