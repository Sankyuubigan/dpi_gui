//! Compile-only проверка production-выражений настоящей WinDivert.dll.
//! Тест не открывает handle и не вызывает capture/recv/send/команду службы.

use super::{load_syms_from, GetLastError, Syms, WinDivertAddress, LAYER_NETWORK};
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

/// Живой регресс (14.12): плоский конъюнкт `tcp.X != p and udp.X != p`
/// компилируется, но ложен для КАЖДОГО пакета (чужое поле протокола) — capture
/// молчал при живом traffiке. Sniff-хендл с production-фильтром обязан увидеть
/// пакеты; без elevation/драйвера честно ignored через env-гейт.
#[test]
#[ignore = "нужны права администратора + служба WinDivert; запуск: cargo test --release -- --ignored production_network_filter_matches_live_packets"]
fn production_network_filter_matches_live_packets() {
    let syms = test_syms();
    let filter = crate::app_capture::network_filter_for_pool_state(true);
    let c_filter = CString::new(filter.as_str()).expect("фильтр без NUL");
    let handle = unsafe {
        (syms.open)(
            c_filter.as_ptr(),
            LAYER_NETWORK,
            1000,
            // SNIFF|RECV_ONLY: пакеты не изымаем из стека, reinject не нужен.
            0x0001 | 0x0004,
        )
    };
    assert!(
        !handle.is_null() && handle as isize != -1,
        "sniff-хендл не открылся (нужны права администратора), filter={filter}"
    );
    let mut buf = vec![0u8; 0xFFFF];
    let mut packets = 0_u32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline && packets == 0 {
        let mut addr = super::WinDivertAddress {
            timestamp: 0,
            bitfields: 0,
            reserved2: 0,
            union_data: [0u8; 64],
        };
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (syms.recv)(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok != 0 && recv_len > 0 {
            packets += 1;
        } else {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    unsafe {
        (syms.close)(handle);
    }
    assert!(
        packets > 0,
        "production-фильтр не совпал ни с одним пакетом за 3с живого трафика: {filter}"
    );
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

// ---------------------------------------------------------------------------
// 10-ответ Q9: property-прогон production-фильтров через настоящий
// WinDivertHelperEvalFilter по синтетическим IPv4-пакетам. Handle не открывается.
// ---------------------------------------------------------------------------

const BIT_OUTBOUND: u32 = 1 << 17;
const BIT_LOOPBACK: u32 = 1 << 18;
const BIT_IMPOSTOR: u32 = 1 << 19;

fn eval_addr(bits: u32) -> WinDivertAddress {
    WinDivertAddress {
        timestamp: 0,
        bitfields: bits, // layer=0 (NETWORK), event=0
        reserved2: 0,
        union_data: [0u8; 64],
    }
}

/// Минимум IPv4+TCP/UDP, достаточный полям фильтра (SrcPort/DstPort/Syn).
fn synthetic_packet(proto: u8, src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 60];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(60u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    if proto == 6 {
        pkt[32] = 0x50; // data offset = 5 (иначе WinDivert не парсит TCP: все tcp.* = false)
        pkt[33] = 0x02; // TCP SYN
    }
    pkt
}

fn eval_matches(syms: &Syms, filter: &str, pkt: &[u8], addr: &WinDivertAddress) -> bool {
    let c_filter = CString::new(filter).expect("фильтр без NUL");
    let ok = unsafe {
        (syms.eval_filter)(
            c_filter.as_ptr(),
            pkt.as_ptr(),
            pkt.len() as u32,
            addr,
        )
    };
    ok != 0
}

#[test]
fn eval_capture_filter_outbound_relay_and_exclusions() {
    let syms = test_syms();
    let filter = crate::app_capture::network_filter_for_pool_state(true);
    let (pool_s, _pool_e) = crate::dpi_direct::test_source_port_bounds();
    let local = [192, 168, 1, 10];
    let remote = [93, 184, 216, 34];
    let out = eval_addr(BIT_OUTBOUND);
    let inb = eval_addr(0);

    // Обычные outbound TCP/UDP приложения ОБЯЗАНЫ попадать в перехват (раньше
    // фильтр резал 100% outbound — инцидент 14.12).
    for proto in [6u8, 17] {
        assert!(
            eval_matches(&syms, &filter,
                &synthetic_packet(proto, local, 55000, remote, 443), &out),
            "outbound proto={proto} 55000->443 должен совпадать; filter={filter}"
        );
    }
    // Ответы релея (outbound от 58001 — relay порт активного канала dpi) — тоже true.
    assert!(eval_matches(&syms, &filter,
        &synthetic_packet(6, local, 58001, local, 55000), &out), "relay-reply TCP должен совпадать");
    assert!(eval_matches(&syms, &filter,
        &synthetic_packet(17, local, 58001, local, 55000), &out), "relay-reply UDP должен совпадать");
    // Исключения: порты пула dpi_direct и боевые 7897/9097 (Src или Dst) — false.
    for proto in [6u8, 17] {
        assert!(!eval_matches(&syms, &filter,
            &synthetic_packet(proto, local, pool_s, remote, 443), &out),
            "outbound proto={proto} src=пул должен исключаться");
        assert!(!eval_matches(&syms, &filter,
            &synthetic_packet(proto, local, 55000, remote, 7897), &out),
            "outbound proto={proto} dst=7897 должен исключаться");
        assert!(!eval_matches(&syms, &filter,
            &synthetic_packet(proto, local, 9097, remote, 443), &out),
            "outbound proto={proto} src=9097 должен исключаться");
    }
    // Inbound, impostor, loopback — false при outbound-only захвате.
    assert!(!eval_matches(&syms, &filter,
        &synthetic_packet(6, remote, 443, local, 55000), &inb), "inbound TCP не должен попадать");
    assert!(!eval_matches(&syms, &filter,
        &synthetic_packet(6, local, 55000, remote, 443), &eval_addr(BIT_OUTBOUND | BIT_IMPOSTOR)),
        "impostor не должен попадать");
    assert!(!eval_matches(&syms, &filter,
        &synthetic_packet(6, local, 55000, remote, 443), &eval_addr(BIT_OUTBOUND | BIT_LOOPBACK)),
        "loopback не должен попадать");
}

#[test]
fn eval_winws_raw_filter_pool_and_direction() {
    let syms = test_syms();
    let filter = crate::dpi_direct::windivert_raw_filter();
    let (pool_s, _pool_e) = crate::dpi_direct::test_source_port_bounds();
    let local = [192, 168, 1, 10];
    let remote = [8, 8, 8, 8];
    let lan = [192, 168, 1, 5];

    for proto in [6u8, 17] {
        assert!(eval_matches(&syms, &filter,
            &synthetic_packet(proto, local, pool_s, remote, 443), &eval_addr(BIT_OUTBOUND)),
            "winws outbound proto={proto} из пула наружу должен совпадать");
        assert!(!eval_matches(&syms, &filter,
            &synthetic_packet(proto, local, 55000, remote, 443), &eval_addr(BIT_OUTBOUND)),
            "winws outbound proto={proto} вне пула не должен совпадать");
    }
    // Inbound SYN в пул — true; inbound не-SYN (ACK-бит вместо SYN) — false.
    assert!(eval_matches(&syms, &filter,
        &synthetic_packet(6, remote, 443, local, pool_s), &eval_addr(0)),
        "winws inbound SYN в пул должен совпадать");
    let mut ack_pkt = synthetic_packet(6, remote, 443, local, pool_s);
    ack_pkt[33] = 0x10; // только ACK
    assert!(!eval_matches(&syms, &filter, &ack_pkt, &eval_addr(0)),
        "winws inbound без SYN/FIN/RST не должен совпадать");
    // Приватный dst — false.
    assert!(!eval_matches(&syms, &filter,
        &synthetic_packet(6, local, pool_s, lan, 443), &eval_addr(BIT_OUTBOUND)),
        "winws outbound в LAN не должен совпадать");
}

/// ABI-тест 5-аргументного WinDivertSend (10-ответ Q9): capture-passthrough
/// живого пакета обязан вернуться Ok, а не 998. Нужны elevation + служба.
/// Запуск: cargo test --release -- --ignored send_abi_five_argument_passthrough_ok
#[test]
#[ignore = "нужны права администратора + служба WinDivert; запуск с --ignored"]
fn send_abi_five_argument_passthrough_ok() {
    let syms = test_syms();
    let filter = CString::new("tcp or udp").expect("фильтр без NUL");
    let handle = unsafe {
        (syms.open)(filter.as_ptr(), LAYER_NETWORK, 1000, 0) // capture, не sniff
    };
    assert!(
        !handle.is_null() && handle as isize != -1,
        "capture-хендл не открылся (нужны права администратора)"
    );
    let mut buf = vec![0u8; 0xFFFF];
    let mut sent_ok = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !sent_ok {
        let mut addr = WinDivertAddress {
            timestamp: 0, bitfields: 0, reserved2: 0, union_data: [0u8; 64],
        };
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (syms.recv)(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok != 0 && recv_len > 0 {
            let packet = buf[..recv_len as usize].to_vec();
            let mut sent_len: u32 = 0;
            let sent = unsafe {
                (syms.send)(
                    handle,
                    packet.as_ptr(),
                    packet.len() as u32,
                    &mut sent_len,
                    &addr,
                )
            };
            let last_err = unsafe { GetLastError() };
            assert_eq!(
                sent, 1,
                "5-аргументный WinDivertSend обязан вернуть Ok (не 998); GetLastError={last_err}"
            );
            sent_ok = true;
        } else {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    unsafe {
        (syms.close)(handle);
    }
    assert!(sent_ok, "не пойман ни один живой пакет для passthrough за 5с");
}
