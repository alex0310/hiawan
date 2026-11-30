use super::*;

#[test]
fn list_names_are_strict() {
    assert!(valid_list_name("ai"));
    assert!(valid_list_name("inside-kvas_2"));
    assert!(!valid_list_name("../etc/passwd"));
    assert!(!valid_list_name("/etc/passwd"));
    assert!(!valid_list_name("a/b"));
    assert!(!valid_list_name(""));
    assert!(!valid_list_name("x".repeat(33).as_str()));
    assert!(!valid_list_name("Upper"));
    assert_eq!(list_path("ai"), "/etc/hiawan/lists/ai.txt");
}

#[test]
fn github_blob_urls_become_raw() {
    assert_eq!(
        normalize_github_url(
            "https://github.com/itdoginfo/allow-domains/blob/main/Russia/inside-kvas.lst"
        ),
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-kvas.lst"
    );
    assert_eq!(
        normalize_github_url(
            "https://github.com/itdoginfo/allow-domains/blob/main/Services/chatgpt.lst"
        ),
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/chatgpt.lst"
    );
    assert_eq!(
        normalize_github_url(
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst"
        ),
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst"
    );
    assert_eq!(
        normalize_github_url(
            "http://github.com/itdoginfo/allow-domains/blob/main/Services/discord.lst"
        ),
        "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst"
    );
    assert_eq!(
        normalize_github_url("https://example.com/list.txt"),
        "https://example.com/list.txt"
    );
}

#[test]
fn lst_lines_are_normalized_and_deduplicated() {
    let list = "# comment\n\nChatGPT.COM\n||youtube.com^\nhttps://discord.com/app\nfull:openai.com:443\n1.2.3.4\nnot a domain\nchatgpt.com\n";
    let got = normalize_domains(list);
    assert_eq!(
        got,
        vec!["chatgpt.com", "youtube.com", "discord.com", "openai.com"]
    );
    assert_eq!(domain_count(list), 4);
    assert_eq!(MAX_LIST_BYTES, 512 * 1024);
    assert!(!too_many_lines(&"a.example\n".repeat(5000)));
    assert!(too_many_lines(&"a.example\n".repeat(5001)));
}

#[test]
fn invalid_labels_are_rejected() {
    assert_eq!(
        normalize_domains("-bad.example\nfoo..bar\nlocalhost\n").len(),
        0
    );
    assert_eq!(normalize_domains("a.example\na.example\n").len(), 1);
}
