#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CensorshipStrategy {
    Sni = 0,
    TlsObfuscator = 1,
    SniReality = 2,
    Chrome149 = 24,
    Chrome148 = 23,
    Chrome147 = 22,
    Chrome146 = 21,
    Chrome145 = 20,
    Firefox151 = 62,
    Firefox150 = 61,
    Firefox149 = 60,
    Yandex26_4 = 83,
    Yandex26_3 = 82,
    Yandex25 = 81,
    Yandex24 = 80,
    Safari26_5 = 101,
    Safari26_4 = 100,
}

impl CensorshipStrategy {
    /// Map the upstream `--bypass-method` string to a strategy. Unknown values
    /// fall back to the upstream default (Yandex 26.4 reality mode).
    pub fn from_bypass_method(method: &str) -> Self {
        match method {
            "obfuscation" => CensorshipStrategy::TlsObfuscator,
            "sni" => CensorshipStrategy::Sni,
            "sni-reality" => CensorshipStrategy::SniReality,
            "sni-spoofing-chrome-149" => CensorshipStrategy::Chrome149,
            "sni-spoofing-chrome-148" => CensorshipStrategy::Chrome148,
            "sni-spoofing-chrome-147" => CensorshipStrategy::Chrome147,
            "sni-spoofing-chrome-146" => CensorshipStrategy::Chrome146,
            "sni-spoofing-chrome-145" => CensorshipStrategy::Chrome145,
            "sni-spoofing-firefox-151" => CensorshipStrategy::Firefox151,
            "sni-spoofing-firefox-150" => CensorshipStrategy::Firefox150,
            "sni-spoofing-firefox-149" => CensorshipStrategy::Firefox149,
            "sni-spoofing-yandex-26-4" => CensorshipStrategy::Yandex26_4,
            "sni-spoofing-yandex-26-3" => CensorshipStrategy::Yandex26_3,
            "sni-spoofing-yandex-25" => CensorshipStrategy::Yandex25,
            "sni-spoofing-yandex-24" => CensorshipStrategy::Yandex24,
            "sni-spoofing-safari-26-5" => CensorshipStrategy::Safari26_5,
            "sni-spoofing-safari-26-4" => CensorshipStrategy::Safari26_4,
            _ => CensorshipStrategy::Yandex26_4,
        }
    }

    /// Reality-mode strategies run the fake TLS handshake before the real
    /// (obfuscated) handshake. Plain `obfuscation` skips it.
    pub fn is_reality(self) -> bool {
        !matches!(
            self,
            CensorshipStrategy::TlsObfuscator | CensorshipStrategy::Sni
        )
    }
}

#[cfg(test)]
mod tests {
    use super::CensorshipStrategy as S;

    #[test]
    fn bypass_method_mapping() {
        let cases = [
            ("obfuscation", S::TlsObfuscator),
            ("sni", S::Sni),
            ("sni-reality", S::SniReality),
            ("sni-spoofing-chrome-149", S::Chrome149),
            ("sni-spoofing-chrome-148", S::Chrome148),
            ("sni-spoofing-chrome-147", S::Chrome147),
            ("sni-spoofing-chrome-146", S::Chrome146),
            ("sni-spoofing-chrome-145", S::Chrome145),
            ("sni-spoofing-firefox-151", S::Firefox151),
            ("sni-spoofing-firefox-150", S::Firefox150),
            ("sni-spoofing-firefox-149", S::Firefox149),
            ("sni-spoofing-yandex-26-4", S::Yandex26_4),
            ("sni-spoofing-yandex-26-3", S::Yandex26_3),
            ("sni-spoofing-yandex-25", S::Yandex25),
            ("sni-spoofing-yandex-24", S::Yandex24),
            ("sni-spoofing-safari-26-5", S::Safari26_5),
            ("sni-spoofing-safari-26-4", S::Safari26_4),
            ("unknown", S::Yandex26_4),
        ];
        for (name, expected) in cases {
            assert_eq!(S::from_bypass_method(name), expected, "{name}");
        }
    }

    #[test]
    fn reality_flag() {
        assert!(!S::TlsObfuscator.is_reality());
        assert!(!S::Sni.is_reality());
        assert!(S::SniReality.is_reality());
        assert!(S::Chrome149.is_reality());
        assert!(S::Yandex26_4.is_reality());
    }
}
