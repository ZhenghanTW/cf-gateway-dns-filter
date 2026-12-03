use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CHUNK_SIZE: usize = 1000; // Cloudflare Gateway 單一 List 上限為 1,000 筆
const DEFAULT_PREFIX: &str = "AdBlock-";
const DEFAULT_RULE_NAME: &str = "AdBlock-Rule";

#[derive(Serialize)]
struct CreateListRequest {
    name: String,
    #[serde(rename = "type")]
    list_type: String,
    items: Vec<ListItem>,
    description: String,
}

#[derive(Serialize)]
struct ListItem {
    value: String,
}

#[derive(Deserialize)]
struct GatewayListItem {
    value: String,
}

#[derive(Deserialize)]
struct CfApiResponse<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<CfError>,
}

#[derive(Deserialize, Debug, Default)]
#[allow(dead_code)]
struct CfError {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize, Clone)]
struct GatewayList {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct GatewayRule {
    id: String,
    name: String,
    #[serde(default)]
    traffic: String,
}

#[derive(Serialize)]
struct CreateRuleRequest {
    name: String,
    description: String,
    action: String,
    enabled: bool,
    traffic: String,
    filters: Vec<String>,
    precedence: i32,
}

#[tokio::main]
async fn main() -> Result<()> {
    let account_id = env::var("CF_ACCOUNT_ID").context("缺少 CF_ACCOUNT_ID")?;
    let api_token = env::var("CF_API_TOKEN").context("缺少 CF_API_TOKEN")?;
    let mode = env::var("MODE").unwrap_or_else(|_| "upload".to_string());

    let client = Client::builder()
        .user_agent("cf-gateway-dns-filter-rust/0.3")
        .timeout(Duration::from_secs(30))
        .build()?;

    match mode.as_str() {
        "clean" => {
            let target_prefix = env::var("TARGET_PREFIX")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_PREFIX.to_string());

            let target_rule_prefix = env::var("TARGET_RULE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_RULE_NAME.to_string());

            println!(
                "[MODE=clean] 開始一鍵清除：規則前綴='{}'，清單前綴='{}'",
                target_rule_prefix, target_prefix
            );

            delete_dns_rules_by_prefix(&client, &account_id, &api_token, &target_rule_prefix).await?;
            delete_lists_by_prefix(&client, &account_id, &api_token, &target_prefix).await?;

            println!("[MODE=clean] 清除完成。");
            Ok(())
        }
        "upload" => {
            let max_domains: usize = env::var("MAX_DOMAINS")
                .unwrap_or_else(|_| "300000".to_string())
                .parse()
                .context("MAX_DOMAINS 必須為數字")?;
            let dry_run: bool = env::var("DRY_RUN")
                .unwrap_or_else(|_| "false".to_string())
                .parse()
                .unwrap_or(false);

            let batch_tag = match env::var("BATCH_TAG") {
                Ok(val) if !val.trim().is_empty() => val.trim().to_string(),
                _ => {
                    let secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    format!("{}", secs)
                }
            };

            let list_prefix = if batch_tag.is_empty() {
                DEFAULT_PREFIX.to_string()
            } else {
                format!("{}{}-", DEFAULT_PREFIX, batch_tag)
            };

            let rule_name = if batch_tag.is_empty() {
                DEFAULT_RULE_NAME.to_string()
            } else {
                format!("{}-{}", DEFAULT_RULE_NAME, batch_tag)
            };

            let block_urls = parse_urls_env("BLOCKLIST_URLS");
            let allow_urls = parse_urls_env("ALLOWLIST_URLS");

            if block_urls.is_empty() {
                bail!("請至少設定一個 BLOCKLIST_URLS");
            }

            println!(
                "[MODE=upload] 開始上傳（比對現有清單、不重複新增網域；保留新清單與重疊清單、清理舊資源）"
            );
            println!("本次批次前綴：{} | 規則名稱：{}", list_prefix, rule_name);

            println!("正在下載與處理白名單...");
            let allowlist = fetch_and_parse_domains(&client, &allow_urls).await?;
            println!("白名單有效網域數：{}", allowlist.len());

            println!("正在下載與處理封鎖清單...");
            let mut blocklist = fetch_and_parse_domains(&client, &block_urls).await?;
            blocklist.retain(|d| !allowlist.contains(d));

            // 查詢現存 AdBlock- 清單中的網域，避免重複新增相同網域
            let existing_lists = list_gateway_lists(&client, &account_id, &api_token).await?;
            let existing_domains =
                collect_existing_domains(&client, &account_id, &api_token, &existing_lists, DEFAULT_PREFIX).await?;
            println!("現存 '{}' 清單已收錄網域數：{}", DEFAULT_PREFIX, existing_domains.len());

            let new_only_domains: HashSet<String> = blocklist
                .into_iter()
                .filter(|d| !existing_domains.contains(d))
                .collect();

            let mut sorted_domains: Vec<String> = new_only_domains.into_iter().collect();
            sorted_domains.sort();

            if sorted_domains.len() > max_domains {
                bail!(
                    "新增封鎖網域數量（{}）超過上限（{}），已中止以防超過免費方案配額。",
                    sorted_domains.len(),
                    max_domains
                );
            }

            if sorted_domains.is_empty() {
                println!("沒有需要新增的網域，略過建立新清單與新規則。");
                if !dry_run {
                    cleanup_old_resources_keep_overlapping(
                        &client,
                        &account_id,
                        &api_token,
                        &rule_name,
                        &[],
                    )
                    .await?;
                }
                println!("[MODE=upload] 處理完成！");
                return Ok(());
            }

            let chunks: Vec<&[String]> = sorted_domains.chunks(CHUNK_SIZE).collect();
            println!(
                "本次新增封鎖網域數：{}，將拆分為 {} 份 Cloudflare Lists（每份最多 {} 筆）。",
                sorted_domains.len(),
                chunks.len(),
                CHUNK_SIZE
            );

            if dry_run {
                println!("[DRY_RUN=true] 模擬完成，未對 Cloudflare 帳號做任何變更。");
                return Ok(());
            }

            let mut created_lists: Vec<GatewayList> = Vec::with_capacity(chunks.len());
            for (idx, chunk) in chunks.iter().enumerate() {
                let name = format!("{}{:03}", list_prefix, idx + 1);
                let items = chunk
                    .iter()
                    .map(|domain| ListItem {
                        value: domain.clone(),
                    })
                    .collect();

                let created = create_gateway_list(
                    &client,
                    &account_id,
                    &api_token,
                    CreateListRequest {
                        name: name.clone(),
                        list_type: "DOMAIN".to_string(),
                        items,
                        description: format!("Batch {} managed by cf-gateway-dns-filter", batch_tag),
                    },
                )
                .await?;

                println!("已建立清單：{} ({} 筆)", created.name, chunk.len());
                created_lists.push(created);

                tokio::time::sleep(Duration::from_millis(120)).await;
            }

            let list_ids: Vec<String> = created_lists.into_iter().map(|l| l.id).collect();
            create_dns_block_rule(&client, &account_id, &api_token, &rule_name, &list_ids).await?;
            cleanup_old_resources_keep_overlapping(
                &client,
                &account_id,
                &api_token,
                &rule_name,
                &list_ids,
            )
            .await?;

            println!("[MODE=upload] 上傳與舊資源清理完成！");
            Ok(())
        }
        other => {
            bail!("不支援的 MODE：{}（請使用 upload 或 clean）", other);
        }
    }
}

fn parse_urls_env(key: &str) -> Vec<String> {
    env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn fetch_and_parse_domains(client: &Client, urls: &[String]) -> Result<HashSet<String>> {
    let mut set = HashSet::new();
    for url in urls {
        println!("抓取清單：{}", url);
        let text = client
            .get(url)
            .send()
            .await
            .with_context(|| format!("無法連線至 {}", url))?
            .error_for_status()
            .with_context(|| format!("下載失敗，HTTP 狀態異常：{}", url))?
            .text()
            .await?;

        for line in text.lines() {
            if let Some(domain) = normalize_domain_line(line) {
                set.insert(domain);
            }
        }
    }
    Ok(set)
}

fn normalize_domain_line(raw: &str) -> Option<String> {
    let without_comment = raw.split(['#', '!']).next()?.trim();
    if without_comment.is_empty() {
        return None;
    }

    if without_comment.starts_with("@@") || without_comment.contains("##") {
        return None;
    }

    let mut candidate = without_comment
        .split_whitespace()
        .last()?
        .to_lowercase();

    if let Some(stripped) = candidate.strip_prefix("||") {
        candidate = stripped.split('^').next()?.to_string();
    }

    candidate = candidate.trim_matches('.').to_string();

    if candidate.is_empty()
        || candidate.len() > 253
        || !candidate.contains('.')
        || candidate == "localhost"
        || candidate == "0.0.0.0"
        || candidate == "127.0.0.1"
    {
        return None;
    }

    let valid = candidate.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    });

    if valid {
        Some(candidate)
    } else {
        None
    }
}

async fn list_gateway_lists(
    client: &Client,
    account_id: &str,
    token: &str,
) -> Result<Vec<GatewayList>> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/lists",
        account_id
    );
    let resp: CfApiResponse<Vec<GatewayList>> = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await?
        .json()
        .await?;

    if !resp.success {
        bail!("查詢 Cloudflare Lists 失敗：{:?}", resp.errors);
    }
    Ok(resp.result.unwrap_or_default())
}

async fn collect_existing_domains(
    client: &Client,
    account_id: &str,
    token: &str,
    lists: &[GatewayList],
    prefix: &str,
) -> Result<HashSet<String>> {
    let mut domains = HashSet::new();
    for list in lists {
        if !list.name.starts_with(prefix) {
            continue;
        }
        let url = format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/gateway/lists/{}/items",
            account_id, list.id
        );
        let resp: CfApiResponse<Vec<GatewayListItem>> = client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await?
            .json()
            .await?;

        if !resp.success {
            bail!("查詢 List {} ({}) 項目失敗：{:?}", list.name, list.id, resp.errors);
        }

        if let Some(items) = resp.result {
            for item in items {
                domains.insert(item.value.trim().to_lowercase());
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    Ok(domains)
}

async fn delete_gateway_list(
    client: &Client,
    account_id: &str,
    token: &str,
    list_id: &str,
) -> Result<()> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/lists/{}",
        account_id, list_id
    );
    let resp: CfApiResponse<serde_json::Value> = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .await?
        .json()
        .await?;

    if !resp.success {
        bail!("刪除 List {} 失敗：{:?}", list_id, resp.errors);
    }
    Ok(())
}

async fn delete_lists_by_prefix(
    client: &Client,
    account_id: &str,
    token: &str,
    prefix: &str,
) -> Result<()> {
    let lists = list_gateway_lists(client, account_id, token).await?;
    let mut deleted_count = 0;
    for list in lists {
        if list.name.starts_with(prefix) {
            println!("刪除清單：{} ({})", list.name, list.id);
            delete_gateway_list(client, account_id, token, &list.id).await?;
            deleted_count += 1;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    println!("共刪除 {} 份符合前綴 '{}' 的清單。", deleted_count, prefix);
    Ok(())
}

async fn create_gateway_list(
    client: &Client,
    account_id: &str,
    token: &str,
    payload: CreateListRequest,
) -> Result<GatewayList> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/lists",
        account_id
    );
    let resp: CfApiResponse<GatewayList> = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await?
        .json()
        .await?;

    if !resp.success {
        bail!("建立 List 失敗：{:?}", resp.errors);
    }
    resp.result.context("Cloudflare 回傳成功但缺少 List 內容")
}

async fn list_gateway_rules(
    client: &Client,
    account_id: &str,
    token: &str,
) -> Result<Vec<GatewayRule>> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/rules",
        account_id
    );
    let resp: CfApiResponse<Vec<GatewayRule>> = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await?
        .json()
        .await?;

    if !resp.success {
        bail!("查詢 Gateway Rules 失敗：{:?}", resp.errors);
    }
    Ok(resp.result.unwrap_or_default())
}

fn extract_referenced_list_ids(traffic: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = traffic;
    while let Some(pos) = rest.find('$') {
        let after = &rest[pos + 1..];
        let id: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !id.is_empty() {
            ids.push(id.clone());
        }
        rest = &after[id.len()..];
    }
    ids
}

async fn cleanup_old_resources_keep_overlapping(
    client: &Client,
    account_id: &str,
    token: &str,
    current_rule_name: &str,
    new_list_ids: &[String],
) -> Result<()> {
    let all_lists = list_gateway_lists(client, account_id, token).await?;
    let existing_list_ids: HashSet<String> = all_lists.iter().map(|l| l.id.clone()).collect();
    let new_id_set: HashSet<String> = new_list_ids.iter().cloned().collect();
    let mut keep_list_ids: HashSet<String> = new_list_ids.iter().cloned().collect();

    let all_rules = list_gateway_rules(client, account_id, token).await?;
    let base_rule_url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/rules",
        account_id
    );

    let mut deleted_rules = 0;
    for rule in all_rules {
        if rule.name.starts_with(DEFAULT_RULE_NAME) && rule.name != current_rule_name {
            for ref_id in extract_referenced_list_ids(&rule.traffic) {
                if new_id_set.contains(&ref_id) && existing_list_ids.contains(&ref_id) {
                    keep_list_ids.insert(ref_id);
                }
            }

            println!("刪除舊 DNS 規則：{} ({})", rule.name, rule.id);
            let del_url = format!("{}/{}", base_rule_url, rule.id);
            let del_resp: CfApiResponse<serde_json::Value> = client
                .delete(&del_url)
                .bearer_auth(token)
                .send()
                .await?
                .json()
                .await?;
            if !del_resp.success {
                bail!("刪除舊規則 {} 失敗：{:?}", rule.id, del_resp.errors);
            }
            deleted_rules += 1;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    let mut deleted_lists = 0;
    let mut kept_lists = 0;
    for list in all_lists {
        if list.name.starts_with(DEFAULT_PREFIX) {
            if keep_list_ids.contains(&list.id) {
                kept_lists += 1;
                continue;
            }
            println!("刪除舊清單：{} ({})", list.name, list.id);
            delete_gateway_list(client, account_id, token, &list.id).await?;
            deleted_lists += 1;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    println!(
        "清理完成：刪除 {} 條舊規則、{} 份舊清單，保留 {} 份清單（含新清單與重疊清單）。",
        deleted_rules, deleted_lists, kept_lists
    );
    Ok(())
}

async fn delete_dns_rules_by_prefix(
    client: &Client,
    account_id: &str,
    token: &str,
    prefix: &str,
) -> Result<()> {
    let base_url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/rules",
        account_id
    );

    let rules_resp: CfApiResponse<Vec<GatewayRule>> = client
        .get(&base_url)
        .bearer_auth(token)
        .send()
        .await?
        .json()
        .await?;

    if !rules_resp.success {
        bail!("查詢 Gateway Rules 失敗：{:?}", rules_resp.errors);
    }

    let mut deleted_count = 0;
    for rule in rules_resp.result.unwrap_or_default() {
        if rule.name.starts_with(prefix) {
            println!("刪除 DNS 規則：{} ({})", rule.name, rule.id);
            let del_url = format!("{}/{}", base_url, rule.id);
            let del_resp: CfApiResponse<serde_json::Value> = client
                .delete(&del_url)
                .bearer_auth(token)
                .send()
                .await?
                .json()
                .await?;
            if !del_resp.success {
                bail!("刪除規則 {} 失敗：{:?}", rule.id, del_resp.errors);
            }
            deleted_count += 1;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }
    println!("共刪除 {} 條前綴為 '{}' 的 DNS 規則。", deleted_count, prefix);
    Ok(())
}

async fn create_dns_block_rule(
    client: &Client,
    account_id: &str,
    token: &str,
    rule_name: &str,
    list_ids: &[String],
) -> Result<()> {
    if list_ids.is_empty() {
        return Ok(());
    }

    let base_url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/rules",
        account_id
    );

    let expr = list_ids
        .iter()
        .map(|id| format!("any(dns.domains[*] in ${})", id))
        .collect::<Vec<_>>()
        .join(" or ");

    let create_payload = CreateRuleRequest {
        name: rule_name.to_string(),
        description: "Block ad/tracker domains via Rust upload".to_string(),
        action: "block".to_string(),
        enabled: true,
        traffic: expr,
        filters: vec!["dns".to_string()],
        precedence: 1000,
    };

    let create_resp: CfApiResponse<GatewayRule> = client
        .post(&base_url)
        .bearer_auth(token)
        .json(&create_payload)
        .send()
        .await?
        .json()
        .await?;

    if !create_resp.success {
        bail!("建立 DNS 規則失敗：{:?}", create_resp.errors);
    }

    println!("已建立 DNS 阻擋規則：{}", rule_name);
    Ok(())
}