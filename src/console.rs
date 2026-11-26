/// Whether the log may color its output, following `CLICOLOR_FORCE`, `FORCE_COLOR`, `NO_COLOR`
/// and `CLICOLOR`
pub fn console_ansi_enabled() -> bool {
    resolve_ansi_enabled(
        std::env::var("CLICOLOR_FORCE").ok().as_deref(),
        std::env::var("FORCE_COLOR").ok().as_deref(),
        std::env::var("NO_COLOR").ok().as_deref(),
        std::env::var("CLICOLOR").ok().as_deref(),
    )
}

fn resolve_ansi_enabled(
    clicolor_force: Option<&str>,
    force_color: Option<&str>,
    no_color: Option<&str>,
    clicolor: Option<&str>,
) -> bool {
    if clicolor_force.is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    if force_color.is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if clicolor.is_some_and(|v| v == "0") {
        return false;
    }
    true
}

/// Translates legacy `&` formatting codes (`&0`-`&9`, `&a`-`&f`, `&k`-`&o`, `&r`, `&x`, and
/// hex shorthand `&#RRGGBB`) into Minecraft `§` formatting codes.
pub fn translate_color_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            if let Some(&next) = chars.peek() {
                if next == '#' {
                    let mut clone = chars.clone();
                    let _ = clone.next();
                    let mut hex_chars = ['\0'; 6];
                    let mut valid = true;
                    for slot in &mut hex_chars {
                        if let Some(hc) = clone.next()
                            && hc.is_ascii_hexdigit()
                        {
                            *slot = hc.to_ascii_lowercase();
                        } else {
                            valid = false;
                            break;
                        }
                    }
                    if valid {
                        chars = clone;
                        out.push_str("§x");
                        for hc in hex_chars {
                            out.push('§');
                            out.push(hc);
                        }
                        continue;
                    }
                } else if matches!(
                    next.to_ascii_lowercase(),
                    '0'..='9' | 'a'..='f' | 'k'..='o' | 'r' | 'x'
                ) {
                    chars.next();
                    out.push('§');
                    out.push(next.to_ascii_lowercase());
                    continue;
                }
            }
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strips Minecraft `§` color and formatting codes from a string.
pub fn strip_formatting_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '§' {
            let _ = chars.next();
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_resolution_respects_standard_env_vars() {
        assert!(resolve_ansi_enabled(None, None, None, None));
        assert!(!resolve_ansi_enabled(None, None, Some("1"), None));
        assert!(resolve_ansi_enabled(None, None, Some(""), None));
        assert!(!resolve_ansi_enabled(None, None, None, Some("0")));
        assert!(resolve_ansi_enabled(Some("1"), None, Some("1"), Some("0")));
        assert!(resolve_ansi_enabled(None, Some("true"), Some("1"), None));
    }

    #[test]
    fn translate_and_strip_color_codes_support_legacy_and_hex() {
        assert_eq!(
            translate_color_codes("&cAlert &7&lNow & Later"),
            "§cAlert §7§lNow & Later"
        );
        assert_eq!(
            translate_color_codes("&#FF5500Hex &x&0&0&a&a&f&fCode"),
            "§x§f§f§5§5§0§0Hex §x§0§0§a§a§f§fCode"
        );
        assert_eq!(
            strip_formatting_codes("§x§f§f§5§5§0§0Hex §a§lVine §7» §fProxy"),
            "Hex Vine » Proxy"
        );
    }
}
