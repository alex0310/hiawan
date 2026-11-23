//! WebSocket keep-alive and dead-tunnel detection.
//!
//! Upstream enables Boost.Beast's `keep_alive_pings` with an `idle_timeout` of
//! 15 s (`websocket_client.cpp`), i.e. the C++ client sends a WebSocket Ping as
//! soon as the connection has been idle for 15 s. That matters on a router: the
//! WAN side is frequently another NAT/CGNAT (the client only ever sees a private
//! gateway), and such gateways drop a silent TCP flow after a few minutes. The
//! next write then fails with `Broken pipe`, which is exactly what happened
//! after ~3.5 min and ~5.3 min on the Mi Router 4C before this was ported.
//!
//! The same timer doubles as dead-peer detection: a live peer answers pings (and
//! the server itself pings after 60 s without inbound data), so a tunnel that
//! has not delivered a single frame for `dead_after` is gone even though the
//! socket still looks writable.
//!
//! The logic lives in a small pure state machine so the timing can be unit
//! tested without a socket.

use std::time::{Duration, Instant};

/// Send a ping after this much outbound silence (upstream `idle_timeout`).
pub const PING_IDLE: Duration = Duration::from_secs(15);

/// Default silence window after which the tunnel is considered dead. Sized so a
/// couple of lost pings are tolerated but a dead NAT mapping is still noticed
/// long before the peer's session timeout.
pub const DEAD_AFTER: Duration = Duration::from_secs(90);

/// Dead-detection window for a custom ping interval: leave room for several
/// unanswered pings, but never flap on a short interval.
pub fn dead_after_for(ping_idle: Duration) -> Duration {
    (ping_idle * 6).max(Duration::from_secs(60))
}

/// What the relay should do on this tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Send a WebSocket ping. Carries the idle time and the ping sequence
    /// number so the caller can log it without duplicating bookkeeping.
    Ping { idle: Duration, seq: u64 },
}

/// Tracks inbound/outbound activity and decides when to ping or to give up.
#[derive(Debug)]
pub struct Keepalive {
    ping_idle: Duration,
    dead_after: Duration,
    last_out: Instant,
    last_in: Instant,
    pings: u64,
    pongs: u64,
    /// When the oldest still-unanswered ping was sent.
    outstanding_since: Option<Instant>,
}

impl Keepalive {
    /// Keep-alive with the upstream-derived defaults.
    pub fn new(now: Instant) -> Self {
        Self::with_intervals(now, PING_IDLE, DEAD_AFTER)
    }

    /// Build from the spec's `keepalive_idle` (seconds). `None` keeps the
    /// upstream-derived defaults, `Some(0)` disables keep-alive entirely and
    /// any other value scales the dead-detection window via [`dead_after_for`].
    pub fn from_idle_secs(now: Instant, idle_secs: Option<u32>) -> Self {
        match idle_secs {
            None => Self::new(now),
            Some(0) => Self::with_intervals(now, Duration::ZERO, Duration::ZERO),
            Some(secs) => {
                let idle = Duration::from_secs(u64::from(secs));
                let dead = dead_after_for(idle);
                Self::with_intervals(now, idle, dead)
            }
        }
    }

    /// `ping_idle` of [`Duration::ZERO`] disables pings and dead detection
    /// (used by `--keepalive-idle 0` when a network misbehaves).
    pub fn with_intervals(now: Instant, ping_idle: Duration, dead_after: Duration) -> Self {
        Self {
            ping_idle,
            dead_after,
            last_out: now,
            last_in: now,
            pings: 0,
            pongs: 0,
            outstanding_since: None,
        }
    }

    /// `false` when keep-alive was explicitly disabled.
    pub fn enabled(&self) -> bool {
        !self.ping_idle.is_zero() && !self.dead_after.is_zero()
    }

    pub fn ping_idle(&self) -> Duration {
        self.ping_idle
    }

    pub fn dead_after(&self) -> Duration {
        self.dead_after
    }

    /// Record that we put something on the wire (a data frame, a ping or a
    /// pong). Keeps the connection from being pinged while traffic flows.
    pub fn sent(&mut self, now: Instant) {
        self.last_out = now;
    }

    /// Record a received frame. `pong` marks a WebSocket Pong, i.e. proof that
    /// the peer is answering our pings.
    pub fn received(&mut self, now: Instant, pong: bool) {
        self.last_in = now;
        if pong {
            self.pongs += 1;
            self.outstanding_since = None;
        }
    }

    /// Idle time since the last inbound frame.
    pub fn silent_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_in)
    }

    /// Idle time since the last outbound frame.
    pub fn quiet_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_out)
    }

    pub fn pings(&self) -> u64 {
        self.pings
    }

    pub fn pongs(&self) -> u64 {
        self.pongs
    }

    /// How long the oldest unanswered ping has been outstanding.
    pub fn unanswered_for(&self, now: Instant) -> Option<Duration> {
        self.outstanding_since
            .map(|t| now.saturating_duration_since(t))
    }

    /// Advance the clock: returns `Ping` once the outbound path has been idle
    /// for `ping_idle`.
    pub fn poll(&mut self, now: Instant) -> Action {
        if self.ping_idle.is_zero() {
            return Action::None;
        }
        let idle = now.saturating_duration_since(self.last_out);
        if idle < self.ping_idle {
            return Action::None;
        }
        self.last_out = now;
        self.pings += 1;
        if self.outstanding_since.is_none() {
            self.outstanding_since = Some(now);
        }
        Action::Ping {
            idle,
            seq: self.pings,
        }
    }

    /// Has nothing arrived for long enough that the tunnel must be dead?
    pub fn dead(&self, now: Instant) -> bool {
        self.enabled() && now.saturating_duration_since(self.last_in) >= self.dead_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    #[test]
    fn no_ping_while_traffic_flows() {
        let t0 = Instant::now();
        let mut ka = Keepalive::new(t0);
        for secs in 1..=10 {
            ka.sent(t0 + Duration::from_secs(secs));
            assert_eq!(ka.poll(t0 + Duration::from_secs(secs)), Action::None);
        }
        assert_eq!(ka.pings(), 0);
    }

    #[test]
    fn pings_after_the_idle_interval_and_keeps_repeating() {
        let t0 = Instant::now();
        let mut ka = Keepalive::with_intervals(t0, Duration::from_secs(15), DEAD_AFTER);
        assert_eq!(ka.poll(t0 + Duration::from_secs(14)), Action::None);
        assert_eq!(
            ka.poll(t0 + Duration::from_secs(15)),
            Action::Ping {
                idle: Duration::from_secs(15),
                seq: 1
            }
        );
        // A ping counts as outbound traffic, so the next one is a full
        // interval later.
        assert_eq!(ka.poll(t0 + Duration::from_secs(29)), Action::None);
        assert_eq!(
            ka.poll(t0 + Duration::from_secs(30)),
            Action::Ping {
                idle: Duration::from_secs(15),
                seq: 2
            }
        );
        assert_eq!(ka.pings(), 2);
    }

    #[test]
    fn a_pong_clears_the_unanswered_marker() {
        let t0 = Instant::now();
        let mut ka = Keepalive::new(t0);
        ka.poll(t0 + Duration::from_secs(15));
        assert_eq!(
            ka.unanswered_for(t0 + Duration::from_secs(20)),
            Some(Duration::from_secs(5))
        );
        ka.received(t0 + Duration::from_secs(21), true);
        assert_eq!(ka.unanswered_for(t0 + Duration::from_secs(22)), None);
        assert_eq!(ka.pongs(), 1);
        // Inbound data resets the silence clock.
        assert_eq!(
            ka.silent_for(t0 + Duration::from_secs(22)),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn non_pong_frames_count_as_activity_but_not_as_answers() {
        let t0 = Instant::now();
        let mut ka = Keepalive::new(t0);
        ka.poll(t0 + Duration::from_secs(15));
        // A server ping (or any data frame) proves the path is alive.
        ka.received(t0 + Duration::from_secs(30), false);
        assert_eq!(ka.silent_for(t0 + Duration::from_secs(30)), Duration::ZERO);
        assert_eq!(ka.pongs(), 0);
        assert_eq!(
            ka.unanswered_for(t0 + Duration::from_secs(31)),
            Some(Duration::from_secs(16))
        );
    }

    #[test]
    fn silence_beyond_the_window_means_dead() {
        let t0 = Instant::now();
        let mut ka =
            Keepalive::with_intervals(t0, Duration::from_secs(15), Duration::from_secs(90));
        assert!(!ka.dead(t0 + Duration::from_secs(89)));
        assert!(ka.dead(t0 + Duration::from_secs(90)));
        // Inbound traffic revives the tunnel.
        ka.received(t0 + Duration::from_secs(90), true);
        assert!(!ka.dead(t0 + Duration::from_secs(90)));
        assert!(!ka.dead(t0 + Duration::from_secs(179)));
        assert!(ka.dead(t0 + Duration::from_secs(180)));
    }

    #[test]
    fn dead_window_scales_with_a_custom_interval() {
        assert_eq!(
            dead_after_for(Duration::from_secs(15)),
            Duration::from_secs(90)
        );
        // Short intervals must not flap: the floor keeps four pings of slack.
        assert_eq!(
            dead_after_for(Duration::from_secs(5)),
            Duration::from_secs(60)
        );
        assert_eq!(
            dead_after_for(Duration::from_secs(30)),
            Duration::from_secs(180)
        );
    }

    #[test]
    fn from_idle_secs_applies_default_disable_and_custom_windows() {
        let t0 = Instant::now();
        let default = Keepalive::from_idle_secs(t0, None);
        assert_eq!(default.ping_idle(), PING_IDLE);
        assert_eq!(default.dead_after(), DEAD_AFTER);

        let mut off = Keepalive::from_idle_secs(t0, Some(0));
        assert!(!off.enabled());
        assert_eq!(off.poll(t0 + Duration::from_secs(600)), Action::None);
        assert!(!off.dead(t0 + Duration::from_secs(600)));

        let mut custom = Keepalive::from_idle_secs(t0, Some(5));
        assert!(custom.enabled());
        assert_eq!(custom.ping_idle(), Duration::from_secs(5));
        assert_eq!(custom.dead_after(), dead_after_for(Duration::from_secs(5)));
        assert_eq!(custom.poll(t0 + Duration::from_secs(4)), Action::None);
        assert_eq!(
            custom.poll(t0 + Duration::from_secs(5)),
            Action::Ping {
                idle: Duration::from_secs(5),
                seq: 1
            }
        );
    }

    #[test]
    fn quiet_for_tracks_outbound_silence() {
        let t0 = Instant::now();
        let mut ka = Keepalive::new(t0);
        assert_eq!(ka.quiet_for(t0), Duration::ZERO);
        assert!(ka.quiet_for(at(10)) >= Duration::from_secs(10));
        ka.sent(t0 + Duration::from_secs(10));
        assert!(ka.quiet_for(at(13)) >= Duration::from_secs(3));
        assert_eq!(ka.quiet_for(t0), Duration::ZERO);
    }

    #[test]
    fn a_zero_interval_disables_everything() {
        let t0 = Instant::now();
        let mut ka = Keepalive::with_intervals(t0, Duration::ZERO, Duration::ZERO);
        assert!(!ka.enabled());
        assert_eq!(ka.poll(t0 + Duration::from_secs(600)), Action::None);
        assert!(!ka.dead(t0 + Duration::from_secs(600)));
        assert_eq!(ka.pings(), 0);
    }
}
