//! Обработка событий Generic Netlink и signalfd (одна ответственность).

use super::{log, now_ms};
use hiawan_core::engine::{self, EngineAction, EngineEvent, FiveTuple, SteerEngine};
use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_core::mark;
use hiawan_steerd::genl::{GenlClient, GenlError, PacketEvent, VerdictMsg};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicU32, Ordering};

static LAST_VERDICT_WARN_SEC: AtomicU32 = AtomicU32::new(0);

pub(super) fn feed_packet(
    engine: &mut SteerEngine,
    genl: &mut GenlClient,
    event: &PacketEvent,
    ring: &mut LogRing,
) {
    let tuple = FiveTuple {
        src_ip: event.src_ip,
        dst_ip: event.dst_ip,
        src_port: event.src_port,
        dst_port: event.dst_port,
        l4_proto: event.l4_proto,
        l3_family: event.l3_family,
    };
    // Broadcast/multicast и не-TCP/UDP у short-lived conntrack: ответ из
    // userspace приходит слишком поздно и kmod возвращает -ENOENT на каждом
    // пакете (заливает журнал). nft пропустит их по flags bypass.
    if engine::is_ephemeral_flow(&tuple) {
        return;
    }
    let actions = engine.handle(EngineEvent::PacketCaptured {
        ct_id: event.ct_id,
        tuple,
        packet_num: event.packet_num,
        payload: &event.payload,
        current_ctmark: 0,
        now_ms: now_ms(),
    });
    for action in actions {
        if let EngineAction::SetCtVerdict {
            ct_id,
            tuple,
            new_ctmark,
        } = action
        {
            let mut verdict = VerdictMsg::new(
                ct_id,
                mark::route_id(new_ctmark),
                mark::tag(new_ctmark),
                mark::is_bypass(new_ctmark),
                mark::is_drop(new_ctmark),
            );
            verdict.src_ip = tuple.src_ip;
            verdict.dst_ip = tuple.dst_ip;
            verdict.src_port = tuple.src_port;
            verdict.dst_port = tuple.dst_port;
            verdict.l4_proto = tuple.l4_proto;
            verdict.l3_family = tuple.l3_family;
            if let Err(e) = genl.set_verdict(&verdict) {
                // -ENOENT = conntrack уже исчезла: нормальная гонка для
                // короткоживущих потоков, не заслуживает предупреждения.
                if matches!(e, GenlError::Kernel(-2)) {
                    continue;
                }
                let now = (now_ms() / 1000) as u32;
                let last = LAST_VERDICT_WARN_SEC.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= 30 {
                    LAST_VERDICT_WARN_SEC.store(now, Ordering::Relaxed);
                    log(ring, LogLevel::Warn, &format!("set_verdict: {e}"));
                }
            }
        }
    }
}

pub(super) fn drain_signalfd(fd: i32) -> Vec<libc::signalfd_siginfo> {
    let mut out = Vec::new();
    loop {
        let mut info = MaybeUninit::<libc::signalfd_siginfo>::uninit();
        let n = unsafe {
            libc::read(
                fd,
                info.as_mut_ptr() as *mut libc::c_void,
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if n as usize != std::mem::size_of::<libc::signalfd_siginfo>() {
            break;
        }
        out.push(unsafe { info.assume_init() });
    }
    out
}
