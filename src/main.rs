use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;

const CHUNK_SIZE: usize = 1000; // Cloudflare Gateway 單一 List 上限為 1,000 筆
const RULE_NAME: &str = "Rust-DNS-AdBlock-Rule";
const LIST_PREFIX: &str = "Rust-AdBlock-List-";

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
struct CfApiResponse<T> {
    success: bool,
    result: Option<T>,
    errors: Vec<CfError>,
}

#[derive(Deserialize, Debug)]
struct CfError {
    code: i32,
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
    let max_domains: usize = env::var("MAX_DOMAINS")
        .unwrap_or_else(|_| "300000".to_string())
        .parse()
        .context("MAX_DOMAINS 必須為數字")?;
    let dry_run: bool = env::var("DRY_RUN")
        .unwrap_or_else(|_| "true".to_string())
        .parse()
        .unwrap_or(true);

    let block_urls = parse_urls_env("BLOCKLIST_URLS");
    let allow_urls = parse_urls_env("ALLOWLIST_URLS");

    if block_urls.is_empty() {
        bail!("請至少設定一個 BLOCKLIST_URLS");
    }

    let client = Client::builder()
        .user_agent("cf-gateway-dns-filter-rust/0.1")
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    println!("正在下載與處理白名單...");
    let allowlist = fetch_and_parse_domains(&client, &allow_urls).await?;
    println!("白名單有效網域數：{}", allowlist.len());

    println!("正在下載與處理封鎖清單...");
    let mut blocklist = fetch_and_parse_domains(&client, &block_urls).await?;
    blocklist.retain(|d| !allowlist.contains(d));

    let mut sorted_domains: Vec<String> = blocklist.into_iter().collect();
    sorted_domains.sort();

    if sorted_domains.len() > max_domains {
        bail!(
            "封鎖網域數量（{}）超過上限（{}），已中止以防超過免費方案配額。",
            sorted_domains.len(),
            max_domains
        );
    }

    let chunks: Vec<&[String]> = sorted_domains.chunks(CHUNK_SIZE).collect();
    println!(
        "最終封鎖網域數：{}，將拆分為 {} 份 Cloudflare Lists（每份最多 {} 筆）。",
        sorted_domains.len(),
        chunks.len(),
        CHUNK_SIZE
    );

    if dry_run {
        println!("[DRY_RUN=true] 模擬完成，未對 Cloudflare 帳號做任何變更。");
        return Ok(());
    }

    // 1. 取得現有 Lists 並清理舊的同前綴 Lists
    let existing_lists = list_gateway_lists(&client, &account_id, &api_token).await?;
    for list in existing_lists {
        if list.name.starts_with(LIST_PREFIX) {
            println!("刪除舊清單：{} ({})", list.name, list.id);
            delete_gateway_list(&client, &account_id, &api_token, &list.id).await?;
        }
    }

    // 2. 建立新的 Lists
    let mut created_lists: Vec<GatewayList> = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let name = format!("{}{:03}", LIST_PREFIX, idx + 1);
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
                description: "Managed by cf-gateway-dns-filter (Rust)".to_string(),
            },
        )
        .await?;

        println!("已建立清單：{} ({} 筆)", created.name, chunk.len());
        created_lists.push(created);
    }

    // 3. 建立或更新 DNS 防火牆規則
    let list_ids: Vec<String> = created_lists.into_iter().map(|l| l.id).collect();
    upsert_dns_block_rule(&client, &account_id, &api_token, &list_ids).await?;

    println!("同步完成！");
    Ok(())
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
    // 去除行內註解與前後空白
    let without_comment = raw.split(['#', '!']).next()?.trim();
    if without_comment.is_empty() {
        return None;
    }

    // 跳過 AdBlock 例外規則或元素隱藏規則
    if without_comment.starts_with("@@") || without_comment.contains("##") {
        return None;
    }

    // 處理 hosts 格式（例如：0.0.0.0 example.com 或 127.0.0.1 example.com）
    let mut candidate = without_comment
        .split_whitespace()
        .last()?
        .to_lowercase();

    // 處理 AdBlock 語法（例如：||example.com^）
    if let Some(stripped) = candidate.strip_prefix("||") {
        candidate = stripped.split('^').next()?.to_string();
    }

    candidate = candidate.trim_matches('.').to_string();

    // 基本網域格式檢查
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

async fn upsert_dns_block_rule(
    client: &Client,
    account_id: &str,
    token: &str,
    list_ids: &[String],
) -> Result<()> {
    if list_ids.is_empty() {
        return Ok(());
    }

    let base_url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/gateway/rules",
        account_id
    );

    // 查詢是否已有同名規則，若有則先刪除再重建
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

    for rule in rules_resp.result.unwrap_or_default() {
        if rule.name == RULE_NAME {
            let del_url = format!("{}/{}", base_url, rule.id);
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
        }
    }

    // 組裝 Gateway DNS 過濾表示式：any(dns.domains[*] in $list_id)
    let expr = list_ids
        .iter()
        .map(|id| format!("any(dns.domains[*] in ${})", id))
        .collect::<Vec<_>>()
        .join(" or ");

    let create_payload = CreateRuleRequest {
        name: RULE_NAME.to_string(),
        description: "Block ad/tracker domains via Rust sync tool".to_string(),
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

    println!("已建立 DNS 阻擋規則：{}", RULE_NAME);
    Ok(())
}
