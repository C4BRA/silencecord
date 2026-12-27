use std::time::Duration;

use silence_protocol::RichEmbed;

use crate::image_proc::encode_thumbnail_png;
use crate::Result;

/// Extracts up to 3 HTTP/HTTPS URLs from message text for sender-side private embedding.
pub fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for token in text.split_whitespace() {
        let cleaned = token
            .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';'));
        if (cleaned.starts_with("https://") || cleaned.starts_with("http://"))
            && url::Url::parse(cleaned).is_ok()
            && !urls.contains(&cleaned.to_string())
        {
            urls.push(cleaned.to_string());
            if urls.len() >= 3 {
                break;
            }
        }
    }
    urls
}

/// Parses OpenGraph meta tags + HTML `<title>` without pulling any C/HTML parser deps.
pub fn parse_og_html(page_url: &str, html: &str) -> (RichEmbed, Option<String>) {
    let mut title = None;
    let mut description = None;
    let mut site_name = None;
    let mut og_image = None;

    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel_start) = lower[pos..].find("<meta ") {
        let start = pos + rel_start;
        let Some(rel_end) = lower[start..].find('>') else {
            break;
        };
        let end = start + rel_end + 1;
        let tag = &html[start..end];
        let tag_lower = &lower[start..end];

        let prop = extract_attr(tag, tag_lower, "property")
            .or_else(|| extract_attr(tag, tag_lower, "name"));
        let content = extract_attr(tag, tag_lower, "content");

        if let (Some(p), Some(c)) = (prop, content) {
            let val = decode_basic_entities(c.trim());
            match p.to_ascii_lowercase().as_str() {
                "og:title" | "twitter:title" if title.is_none() => title = Some(val),
                "og:description" | "description" | "twitter:description"
                    if description.is_none() =>
                {
                    description = Some(truncate_chars(&val, 220))
                }
                "og:site_name" if site_name.is_none() => site_name = Some(val),
                "og:image" | "twitter:image" if og_image.is_none() => og_image = Some(val),
                _ => {}
            }
        }
        pos = end;
    }

    if title.is_none() {
        if let Some(s) = lower.find("<title") {
            if let Some(gt) = lower[s..].find('>') {
                let inner_start = s + gt + 1;
                if let Some(e) = lower[inner_start..].find("</title>") {
                    let t = decode_basic_entities(html[inner_start..inner_start + e].trim());
                    if !t.is_empty() {
                        title = Some(truncate_chars(&t, 120));
                    }
                }
            }
        }
    }

    if site_name.is_none() {
        if let Ok(parsed) = url::Url::parse(page_url) {
            site_name = parsed.host_str().map(|h| h.to_string());
        }
    }

    (
        RichEmbed {
            url: page_url.to_string(),
            title,
            description,
            site_name,
            thumbnail_bytes: None,
            thumbnail_mime: None,
        },
        og_image,
    )
}

fn extract_attr<'a>(tag: &'a str, tag_lower: &str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=");
    let idx = tag_lower.find(&needle)?;
    let after = &tag[idx + needle.len()..];
    let first = after.chars().next()?;
    if first == '"' || first == '\'' {
        let rest = &after[1..];
        let end = rest.find(first)?;
        Some(&rest[..end])
    } else {
        let end = after
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(after.len());
        Some(&after[..end])
    }
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Sender-side private link preview fetch.
/// Fetches metadata + a tiny compressed thumbnail (< 12 KiB) so the embed can be packed
/// inside the MLS encrypted message — recipients NEVER touch the target URL!
pub async fn fetch_private_embed(
    page_url: &str,
    client: &reqwest::Client,
) -> Result<Option<RichEmbed>> {
    let resp = client
        .get(page_url)
        .timeout(Duration::from_secs(6))
        .header("User-Agent", "SilenceCord-SenderPreview/0.1")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    let body = resp.text().await?;
    let limited = if body.len() > 200_000 {
        &body[..200_000]
    } else {
        &body
    };
    let (mut embed, og_img) = parse_og_html(page_url, limited);

    if let Some(img_url) = og_img {
        let resolved = url::Url::parse(page_url)
            .ok()
            .and_then(|base| base.join(&img_url).ok())
            .map(|u| u.to_string())
            .unwrap_or(img_url);
        if let Ok(img_resp) = client
            .get(&resolved)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            if img_resp.status().is_success() {
                if let Ok(bytes) = img_resp.bytes().await {
                    if bytes.len() <= 2_000_000 {
                        if let Ok(dyn_img) = image::load_from_memory(&bytes) {
                            if let Ok(thumb) = encode_thumbnail_png(&dyn_img, 180) {
                                if thumb.len() <= 28_000 {
                                    embed.thumbnail_bytes = Some(thumb);
                                    embed.thumbnail_mime = Some("image/png".into());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if embed.title.is_none() && embed.description.is_none() && embed.thumbnail_bytes.is_none() {
        return Ok(None);
    }
    Ok(Some(embed))
}
