//! Действия управления туннелем через control-plane демона.

/// Управление туннелем через control-plane демона, без секретов в argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelAction {
    Up,
    Down,
    Status,
}

impl TunnelAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelAction::Up => "up",
            TunnelAction::Down => "down",
            TunnelAction::Status => "status",
        }
    }

    pub fn parse(s: &str) -> Option<TunnelAction> {
        match s {
            "up" => Some(TunnelAction::Up),
            "down" => Some(TunnelAction::Down),
            "status" => Some(TunnelAction::Status),
            _ => None,
        }
    }
}
