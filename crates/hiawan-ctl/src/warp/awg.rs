//! Параметры обфускации AmneziaWG 1.0/2.0/3.1.

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AwgParams {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    #[serde(default)]
    pub s3: Option<u16>,
    #[serde(default)]
    pub s4: Option<u16>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    /// AWG 3.1: путь к файлу ключа защиты заголовков (ключ не в argv).
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub content_padding_addition: Option<String>,
    #[serde(default)]
    pub rekey_after_time: Option<String>,
    #[serde(default)]
    pub rekey_timeout: Option<String>,
    #[serde(default)]
    pub reject_after_time: Option<String>,
    #[serde(default)]
    pub keepalive_timeout: Option<String>,
    #[serde(default)]
    pub max_handshake_attempts: Option<String>,
    #[serde(default)]
    pub random_trailers: Option<String>,
    #[serde(default)]
    pub disable_cookies: Option<String>,
}

impl AwgParams {
    pub fn render(&self) -> String {
        let mut out = std::format!(
            "jc {} jmin {} jmax {} s1 {} s2 {} h1 {} h2 {} h3 {} h4 {}",
            self.jc,
            self.jmin,
            self.jmax,
            self.s1,
            self.s2,
            self.h1,
            self.h2,
            self.h3,
            self.h4
        );
        for (k, v) in [("s3", self.s3), ("s4", self.s4)] {
            if let Some(v) = v {
                out.push_str(&std::format!(" {k} {v}"));
            }
        }
        for (k, v) in [
            ("i1", self.i1.as_deref()),
            ("i2", self.i2.as_deref()),
            ("i3", self.i3.as_deref()),
            ("i4", self.i4.as_deref()),
            ("i5", self.i5.as_deref()),
        ] {
            if let Some(v) = v {
                out.push_str(&std::format!(" {k} {}", shell_quote_awg(v)));
            }
        }
        // Имена — как в `awg set --help` (v3.1); значения диапазонов остаются строками.
        for (k, v) in [
            (
                "header-protection-key",
                self.header_protection_key.as_deref(),
            ),
            (
                "content-padding-addition",
                self.content_padding_addition.as_deref(),
            ),
            ("rekey-after-time", self.rekey_after_time.as_deref()),
            ("rekey_timeout", self.rekey_timeout.as_deref()),
            ("reject_after_time", self.reject_after_time.as_deref()),
            ("keepalive_timeout", self.keepalive_timeout.as_deref()),
            (
                "max_handshake_attempts",
                self.max_handshake_attempts.as_deref(),
            ),
            ("random-trailers", self.random_trailers.as_deref()),
            ("disable-cookies", self.disable_cookies.as_deref()),
        ] {
            if let Some(v) = v {
                out.push_str(&std::format!(" {k} {}", shell_quote_awg(v)));
            }
        }
        out
    }
}

fn shell_quote_awg(s: &str) -> String {
    // AWG I/J values can be long hex blobs like "<b 0x...>"; quote for sh.
    std::format!("'{}'", s.replace('\'', "'\\''"))
}
