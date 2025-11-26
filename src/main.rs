use anyhow::{Context, Result};
use chrono::Local;
use colored::*;
use futures_util::{stream, SinkExt, StreamExt};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};
use url::Url;

const BANNER: &str = r#"
██████╗ ███████╗████████╗██╗  ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██╔════╝╚══██╔══╝██║  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝█████╗     ██║   ███████║███████╗██║     ███████║██╔██╗ ██║
██╔══██╗██╔══╝     ██║   ██╔══██║╚════██║██║     ██╔══██║██║╚██╗██║
██║  ██║███████╗   ██║   ██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝   ╚═══╝
             >> RETHSCAN - ENHANCED VERSION <<
"#;

#[derive(Debug, Clone)]
struct ScanResult {
    ip: String,
    port: u16,
    protocol: String,
    chain_id: u64,
    block_height: u64,
    latency_ms: u128,
}

struct ScannerConfig {
    target_chain_ids: Vec<u64>,  
    timeout_sec: u64,
    max_retries: u32,
}

#[derive(Clone)]
struct Target {
    ip: String,
    port: u16,
    is_ws: bool,
}

struct Stats {
    total: u64,
    found: AtomicU64,
    failed: AtomicU64,
    retried: AtomicU64,
}

#[tokio::main]
async fn main() -> Result<()> {

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();

    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        println!("\n\n{}", "🛑 Shutdown signal received...".yellow().bold());
        shutdown_clone.store(true, Ordering::SeqCst);
    });

    print!("\x1B[2J\x1B[1;1H");
    println!("{}", BANNER.truecolor(0, 255, 255).bold());

    let masscan_path = ask_input_required("📂 Input Masscan File Path", "list.txt");
    let http_ports_input = ask_input_required(
        "🔌 Target HTTP Ports (comma-separated or range)", 
        "8545,9545 or 8545-8550"
    );
    let target_chain_ids_input = ask_input_required(
        "🔗 Target Chain IDs (comma-separated or range)", 
        "1 or 1,56,137 or 1-10"
    );
    let scan_ws_input = ask_input_optional("⚡ Scan WebSocket?", "yes/no", "no");

    let scan_ws = scan_ws_input.trim().eq_ignore_ascii_case("yes");
    let ws_ports_input = if scan_ws {
        ask_input_required(
            "🔌 Target WS Ports (comma-separated or range)", 
            "8546,8081 or 8546-8550"
        )
    } else {
        String::new()
    };

    let concurrency_input = ask_input_optional("🚀 Concurrency Limit", "100-500", "200");
    let concurrency: usize = concurrency_input.trim().parse().unwrap_or(200).clamp(10, 1000);

    let retry_input = ask_input_optional("🔄 Max Retries per Target", "0-3", "1");
    let max_retries: u32 = retry_input.trim().parse().unwrap_or(1).clamp(0, 3);

    println!("\n{}", "📋 Preparing scan...".cyan());

    let ips = match parse_masscan_file(&masscan_path) {
        Ok(ips) => {
            println!("   ✓ Loaded {} unique IPs", ips.len().to_string().green());
            ips
        },
        Err(e) => {
            eprintln!("{} {}", "❌ Failed to read file:".red().bold(), e);
            return Err(e);
        }
    };

    let http_ports = match parse_ports(&http_ports_input) {
        Ok(ports) => {
            println!("   ✓ HTTP ports: {} ports → {:?}", ports.len(), ports);
            ports
        },
        Err(e) => {
            eprintln!("{} {}", "❌ Invalid HTTP ports:".red().bold(), e);
            return Err(e);
        }
    };

    let ws_ports = if scan_ws {
        match parse_ports(&ws_ports_input) {
            Ok(ports) => {
                println!("   ✓ WS ports: {} ports → {:?}", ports.len(), ports);
                ports
            },
            Err(e) => {
                eprintln!("{} {}", "❌ Invalid WS ports:".red().bold(), e);
                return Err(e);
            }
        }
    } else {
        Vec::new()
    };

    let target_chain_ids = match parse_chain_ids(&target_chain_ids_input) {
        Ok(chains) => {
            println!("   ✓ Target chains: {} chains → {:?}", chains.len(), chains);
            chains
        },
        Err(e) => {
            eprintln!("{} {}", "❌ Invalid chain IDs:".red().bold(), e);
            return Err(e);
        }
    };

    let time_now = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let chain_ids_str = if target_chain_ids.len() == 1 {
        target_chain_ids[0].to_string()
    } else if target_chain_ids.len() <= 3 {
        target_chain_ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join("-")
    } else {
        format!("multi-{}", target_chain_ids.len())
    };
    let output_filename = format!("result-{}-{}.txt", chain_ids_str, time_now);
    let output_file = Arc::new(Mutex::new(File::create(&output_filename)?));

    let mut targets = Vec::new();
    for ip in &ips {
        for port in &http_ports {
            targets.push(Target {
                ip: ip.clone(),
                port: *port,
                is_ws: false,
            });
        }
        if scan_ws {
            for port in &ws_ports {
                targets.push(Target {
                    ip: ip.clone(),
                    port: *port,
                    is_ws: true,
                });
            }
        }
    }

    let total_tasks = targets.len();
    println!("\n{}", "🚀 INITIALIZING ENHANCED SCANNER...".bold().yellow());
    println!("   TARGETS     : {} IPs", ips.len().to_string().cyan());
    println!("   CHAINS      : {} chains → {:?}", target_chain_ids.len().to_string().green(), target_chain_ids);
    println!("   HTTP PORTS  : {} ports", http_ports.len().to_string().green());
    if scan_ws {
        println!("   WS PORTS    : {} ports", ws_ports.len().to_string().blue());
    }
    println!("   TOTAL JOBS  : {} Checks", total_tasks.to_string().cyan());
    println!("   CONCURRENCY : {}", concurrency.to_string().green());
    println!("   MAX RETRIES : {}", max_retries.to_string().yellow());
    println!("   OUTPUT      : {}\n", output_filename.cyan());

    let m = MultiProgress::new();
    let pb = m.add(ProgressBar::new(total_tasks as u64));
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({percent}%) | Found: {msg}",
            )
            .unwrap()
            .progress_chars("█▓▒░-"),
    );

    let pb_clone = pb.clone();
    let progress_updater = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        loop {
            interval.tick().await;
            pb_clone.tick();
        }
    });

    let client = Client::builder()
        .timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(0)
        .pool_idle_timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .build()?;

    let config = Arc::new(ScannerConfig {
        target_chain_ids,
        timeout_sec: 8,  
        max_retries,
    });

    let stats = Arc::new(Stats {
        total: total_tasks as u64,
        found: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        retried: AtomicU64::new(0),
    });

    let start_time = Instant::now();

    let stream = stream::iter(targets);

    stream
        .for_each_concurrent(concurrency, |target| {
            let client = client.clone();
            let config = config.clone();
            let output = output_file.clone();
            let pb = pb.clone();
            let stats = stats.clone();
            let shutdown = shutdown.clone();

            async move {
                if shutdown.load(Ordering::SeqCst) {
                    pb.inc(1);
                    return;
                }

                let mut attempts = 0;
                let max_attempts = config.max_retries + 1;

                while attempts < max_attempts && !shutdown.load(Ordering::SeqCst) {
                    attempts += 1;

                    if attempts > 1 {
                        stats.retried.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(100 * attempts as u64)).await;
                    }

                    let result = if target.is_ws {
                        check_ws_rpc(&target.ip, target.port, &config).await
                    } else {
                        check_http_rpc(&target.ip, target.port, &client, &config).await
                    };

                    match result {
                        Ok(res) => {
                            let found = stats.found.fetch_add(1, Ordering::Relaxed) + 1;
                            let tag = if target.is_ws {
                                "[WS VALID]  ".bold().blue()
                            } else {
                                "[HTTP VALID]".bold().green()
                            };

                            pb.set_message(format!("{}", found.to_string().green()));
                            pb.println(format!(
                                "{} {:<15}:{:<5} | Chain:{} Block:{} {}ms {}",
                                tag,
                                res.ip,
                                res.port,
                                res.chain_id.to_string().cyan(),
                                res.block_height.to_string().yellow(),
                                res.latency_ms,
                                if attempts > 1 {
                                    format!("(retry:{})", attempts - 1).dimmed().to_string()
                                } else {
                                    "".to_string()
                                }
                            ));
                            save_result(output, res).await;
                            break;
                        }
                        Err(_e) => {
                            if attempts >= max_attempts {
                                stats.failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }

                pb.inc(1);
            }
        })
        .await;

    progress_updater.abort();
    pb.finish_with_message(format!("{}", stats.found.load(Ordering::Relaxed)));

    let duration = start_time.elapsed();
    let total_found = stats.found.load(Ordering::Relaxed);
    let total_failed = stats.failed.load(Ordering::Relaxed);
    let total_retried = stats.retried.load(Ordering::Relaxed);

    println!("\n{}", "╔═══════════════════════════════════════════════╗".dimmed());
    println!("{}", "║           SCAN COMPLETED                      ║".bold());
    println!("{}", "╠═══════════════════════════════════════════════╣".dimmed());
    println!("  ⏱️  Duration      : {:?}", duration);
    println!(
        "  ✅ Found         : {} {}",
        total_found.to_string().green().bold(),
        format!("({:.2}%)", (total_found as f64 / stats.total as f64) * 100.0).dimmed()
    );
    println!("  ❌ Failed        : {}", total_failed.to_string().red());
    println!("  🔄 Retries       : {}", total_retried.to_string().yellow());
    println!("  📊 Success Rate  : {:.2}%", (total_found as f64 / stats.total as f64) * 100.0);
    println!("  💾 Output File   : {}", output_filename.cyan());
    println!("{}", "╚═══════════════════════════════════════════════╝".dimmed());

    if shutdown.load(Ordering::SeqCst) {
        println!("\n{}", "⚠️  Scan interrupted by user".yellow());
    }

    Ok(())
}

fn ask_input_required(label: &str, placeholder: &str) -> String {
    loop {
        print!(
            "{} {} [{}]: ",
            "??".blue(),
            label.bold(),
            placeholder.dimmed()
        );
        io::stdout().flush().unwrap();
        let mut buffer = String::new();
        io::stdin().read_line(&mut buffer).unwrap();
        let input = buffer.trim().to_string();

        if !input.is_empty() {
            return input;
        }
        println!("   {} This field is required!", "⚠️".yellow());
    }
}

fn ask_input_optional(label: &str, placeholder: &str, default: &str) -> String {
    print!(
        "{} {} [{}] (default: {}): ",
        "??".blue(),
        label.bold(),
        placeholder.dimmed(),
        default.cyan()
    );
    io::stdout().flush().unwrap();
    let mut buffer = String::new();
    io::stdin().read_line(&mut buffer).unwrap();
    let input = buffer.trim().to_string();

    if input.is_empty() {
        default.to_string()
    } else {
        input
    }
}

fn parse_ports(input: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in input.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let range: Vec<&str> = part.split('-').collect();
            if range.len() == 2 {
                let start: u16 = range[0]
                    .parse()
                    .context(format!("Invalid port number: {}", range[0]))?;
                let end: u16 = range[1]
                    .parse()
                    .context(format!("Invalid port number: {}", range[1]))?;
                if start > end {
                    return Err(anyhow::anyhow!("Invalid port range: {} > {}", start, end));
                }
                for p in start..=end {
                    ports.push(p);
                }
            }
        } else if !part.is_empty() {
            let port: u16 = part
                .parse()
                .context(format!("Invalid port number: {}", part))?;
            ports.push(port);
        }
    }

    if ports.is_empty() {
        return Err(anyhow::anyhow!("No valid ports provided"));
    }

    Ok(ports)
}

fn parse_chain_ids(input: &str) -> Result<Vec<u64>> {
    let mut chain_ids = Vec::new();
    for part in input.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let range: Vec<&str> = part.split('-').collect();
            if range.len() == 2 {
                let start: u64 = range[0]
                    .parse()
                    .context(format!("Invalid chain ID: {}", range[0]))?;
                let end: u64 = range[1]
                    .parse()
                    .context(format!("Invalid chain ID: {}", range[1]))?;
                if start > end {
                    return Err(anyhow::anyhow!("Invalid chain ID range: {} > {}", start, end));
                }
                for id in start..=end {
                    chain_ids.push(id);
                }
            }
        } else if !part.is_empty() {
            let chain_id: u64 = part
                .parse()
                .context(format!("Invalid chain ID: {}", part))?;
            chain_ids.push(chain_id);
        }
    }

    if chain_ids.is_empty() {
        return Err(anyhow::anyhow!("No valid chain IDs provided"));
    }

    Ok(chain_ids)
}

fn parse_masscan_file(path: &str) -> Result<Vec<String>> {
    println!("   ⏳ Reading file: {}", path.cyan());

    let file = File::open(path).context(format!(
        "Cannot open file: {}. Make sure the file exists and you have permission to read it.",
        path
    ))?;

    let reader = BufReader::with_capacity(8 * 1024 * 1024, file); 
    let mut ips = HashSet::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line.context(format!("Error reading line {}", line_num + 1))?;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if trimmed.starts_with("open") {

            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 4 {
                ips.insert(parts[3].to_string());
            }
        } else {

            if trimmed.contains('.') || trimmed.contains(':') {
                ips.insert(trimmed.to_string());
            }
        }
    }

    if ips.is_empty() {
        return Err(anyhow::anyhow!(
            "No valid IP addresses found in file. Check file format."
        ));
    }

    let mut sorted_ips: Vec<String> = ips.into_iter().collect();
    sorted_ips.sort();
    Ok(sorted_ips)
}

async fn check_http_rpc(
    ip: &str,
    port: u16,
    client: &Client,
    config: &ScannerConfig,
) -> Result<ScanResult> {
    let url = format!("http://{}:{}", ip, port);
    let start = Instant::now();

    let payload = json!([
        {"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1},
        {"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}
    ]);

    let resp = timeout(
        Duration::from_secs(config.timeout_sec),
        client.post(&url).json(&payload).send(),
    )
    .await
    .context("HTTP request timeout")?
    .context("HTTP connection failed")?;

    if !resp.status().is_success() {
        return Err(anyhow::anyhow!("HTTP error: {}", resp.status()));
    }

    let data: Value = resp
        .json()
        .await
        .context("Failed to parse JSON response")?;

    let arr = data
        .as_array()
        .context("Response is not a JSON array")?;

    if arr.len() < 2 {
        return Err(anyhow::anyhow!(
            "Incomplete batch response: expected 2, got {}",
            arr.len()
        ));
    }

    if arr[0].get("result").is_none() || arr[1].get("result").is_none() {
        return Err(anyhow::anyhow!("Missing 'result' field in response"));
    }

    let chain_val = parse_hex_or_int(&arr[0]["result"])
        .context("Failed to parse chain ID from response")?;
    let block_val = parse_hex_or_int(&arr[1]["result"]).unwrap_or(0);

    if !config.target_chain_ids.contains(&chain_val) {
        return Err(anyhow::anyhow!(
            "Chain ID not in target list: got {}, expected one of {:?}",
            chain_val,
            config.target_chain_ids
        ));
    }

    Ok(ScanResult {
        ip: ip.to_string(),
        port,
        protocol: "HTTP".to_string(),
        chain_id: chain_val,
        block_height: block_val,
        latency_ms: start.elapsed().as_millis(),
    })
}

async fn check_ws_rpc(ip: &str, port: u16, config: &ScannerConfig) -> Result<ScanResult> {
    let url = Url::parse(&format!("ws://{}:{}", ip, port))
        .context(format!("Invalid WebSocket URL: ws://{}:{}", ip, port))?;

    let start = Instant::now();

    let connect_future = connect_async(url);
    let (mut ws_stream, _) = timeout(
        Duration::from_secs(config.timeout_sec + 5),
        connect_future
    )
    .await
    .context("WebSocket connection timeout")?
    .context("WebSocket connection failed")?;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let chain_req = json!({
        "jsonrpc": "2.0",
        "method": "eth_chainId",
        "params": [],
        "id": 1
    }).to_string();

    ws_stream
        .send(Message::Text(chain_req))
        .await
        .context("Failed to send eth_chainId request")?;

    let mut chain_id = 0;
    let mut attempts = 0;
    let max_attempts = 5;

    while attempts < max_attempts {
        match timeout(
            Duration::from_secs(config.timeout_sec),
            ws_stream.next(),
        ).await {
            Ok(Some(Ok(msg))) => {
                match msg {
                    Message::Text(text) => {

                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            if let Ok(cid) = parse_hex_or_int(&v["result"]) {
                                chain_id = cid;
                                break;  
                            } else {

                                attempts += 1;
                                continue;
                            }
                        } else {

                            attempts += 1;
                            continue;
                        }
                    }
                    Message::Ping(data) => {

                        let _ = ws_stream.send(Message::Pong(data)).await;
                        attempts += 1;
                        continue;  
                    }
                    Message::Pong(_) => {

                        attempts += 1;
                        continue;
                    }
                    Message::Close(_) => {
                        return Err(anyhow::anyhow!("Server closed connection"));
                    }
                    Message::Binary(_) => {

                        attempts += 1;
                        continue;
                    }
                    _ => {
                        attempts += 1;
                        continue;
                    }
                }
            }
            Ok(Some(Err(e))) => {
                return Err(anyhow::anyhow!("WebSocket error: {}", e));
            }
            Ok(None) => {
                return Err(anyhow::anyhow!("Connection closed by server"));
            }
            Err(_) => {
                attempts += 1;
                if attempts >= max_attempts {
                    return Err(anyhow::anyhow!("Timeout waiting for chain ID response"));
                }
                continue;
            }
        }
    }

    if chain_id == 0 {
        let _ = ws_stream.close(None).await;
        return Err(anyhow::anyhow!("Failed to get chain ID from server"));
    }

    if !config.target_chain_ids.contains(&chain_id) {
        let _ = ws_stream.close(None).await;
        return Err(anyhow::anyhow!(
            "Chain ID not in target list: got {}, expected one of {:?}",
            chain_id,
            config.target_chain_ids
        ));
    }

    let block_req = json!({
        "jsonrpc": "2.0",
        "method": "eth_blockNumber",
        "params": [],
        "id": 2
    }).to_string();

    ws_stream
        .send(Message::Text(block_req))
        .await
        .context("Failed to send eth_blockNumber request")?;

    let mut block_height = 0;
    attempts = 0;

    while attempts < max_attempts {
        match timeout(
            Duration::from_secs(config.timeout_sec),
            ws_stream.next(),
        ).await {
            Ok(Some(Ok(msg))) => {
                match msg {
                    Message::Text(text) => {

                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            block_height = parse_hex_or_int(&v["result"]).unwrap_or(0);
                            break;  
                        } else {
                            attempts += 1;
                            continue;
                        }
                    }
                    Message::Ping(data) => {

                        let _ = ws_stream.send(Message::Pong(data)).await;
                        attempts += 1;
                        continue;
                    }
                    Message::Pong(_) => {
                        attempts += 1;
                        continue;
                    }
                    Message::Close(_) => {
                        break;  
                    }
                    Message::Binary(_) => {
                        attempts += 1;
                        continue;
                    }
                    _ => {
                        attempts += 1;
                        continue;
                    }
                }
            }
            Ok(Some(Err(_))) | Ok(None) | Err(_) => {
                attempts += 1;
                if attempts >= max_attempts {
                    break;  
                }
                continue;
            }
        }
    }

    let _ = ws_stream.close(None).await;

    Ok(ScanResult {
        ip: ip.to_string(),
        port,
        protocol: "WS".to_string(),
        chain_id,
        block_height,
        latency_ms: start.elapsed().as_millis(),
    })
}

fn parse_hex_or_int(v: &Value) -> Result<u64> {
    if let Some(s) = v.as_str() {
        let clean = s.trim_start_matches("0x");
        return u64::from_str_radix(clean, 16)
            .context(format!("Failed to parse hex value: {}", s));
    }
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    Err(anyhow::anyhow!(
        "Value is neither string nor number: {:?}",
        v
    ))
}

async fn save_result(file: Arc<Mutex<File>>, res: ScanResult) {
    let mut f = file.lock().await;
    let prefix = if res.protocol == "WS" {
        "ws://"
    } else {
        "http://"
    };
    let _ = writeln!(
        f,
        "{}{}:{}, Chain:{}, Block:{}, Latency:{}ms",
        prefix, res.ip, res.port, res.chain_id, res.block_height, res.latency_ms
    );
}
