use anyhow::{Context, Result};
use chrono::Local;
use colored::*;
use futures_util::{SinkExt, StreamExt};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use reqwest::Client;
use serde_json::{json, Value};
use std::fs::{File};
use std::io::{self, BufRead, BufReader, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};
use url::Url;

const BANNER: &str = r#"
██████╗ ███████╗████████╗██╗  ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██╔════╝╚══██╔══╝██║  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝█████╗     ██║   ███████║███████╗██║     ███████║██╔██╗ ██║
██╔══██╗██╔══╝     ██║   ██╔══██║╚════██║██║     ██╔══██║██║╚██╗██║
██║  ██║███████╗   ██║   ██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
             >> RETHSCAN - EVM RPC SCANNER <<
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
    target_chain_id: u64,
    timeout_sec: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    print!("\x1B[2J\x1B[1;1H");
    println!("{}", BANNER.truecolor(0, 255, 255).bold());

    let masscan_path = ask_input("📂 Input Masscan File Path", "list/txt");
    let http_ports_input = ask_input("🔌 Target HTTP Ports", "e.g., 8545, 8000-8010");
    let target_chain_id_input = ask_input("🔗 Target Chain ID", "Decimal, e.g., 143");
    let scan_ws_input = ask_input("⚡ Scan WebSocket?", "yes/no");

    let scan_ws = scan_ws_input.trim().eq_ignore_ascii_case("yes");
    let ws_ports_input = if scan_ws {
        ask_input("🔌 Target WS Ports", "e.g., 8546, 8000-8010")
    } else {
        String::new()
    };

    let ips = parse_masscan_file(&masscan_path)?;
    let http_ports = parse_ports(&http_ports_input)?;
    let ws_ports = if scan_ws { parse_ports(&ws_ports_input)? } else { Vec::new() };
    let target_chain_id: u64 = target_chain_id_input.trim().parse().context("Invalid Chain ID")?;

    let time_now = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let output_filename = format!("result-{}-{}.txt", target_chain_id, time_now);
    let output_file = Arc::new(Mutex::new(File::create(&output_filename)?));

    let total_ips = ips.len();
    let total_tasks = total_ips * http_ports.len() + if scan_ws { total_ips * ws_ports.len() } else { 0 };

    println!("\n{}", "🚀 INITIALIZING RETHSCAN...".bold().yellow());
    println!("   TARGETS : {} IPs", total_ips.to_string().cyan());
    println!("   CHAIN ID: {}", target_chain_id.to_string().cyan());
    println!("   OUTPUT  : {}\n", output_filename.cyan());

    let m = MultiProgress::new();
    let pb = m.add(ProgressBar::new(total_tasks as u64));
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta}) {msg}")
        .unwrap()
        .progress_chars("#>-"));

    let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
    let semaphore = Arc::new(Semaphore::new(200));
    let config = Arc::new(ScannerConfig { target_chain_id, timeout_sec: 3 });
    let start_time = Instant::now();
    let found_count = Arc::new(Mutex::new(0));

    let mut handles = Vec::new();

    for ip in ips {
        for port in &http_ports {
            let ip = ip.clone();
            let port = *port;
            let sem = semaphore.clone();
            let client = client.clone();
            let config = config.clone();
            let output = output_file.clone();
            let pb = pb.clone();
            let found = found_count.clone();

            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                pb.set_message(format!("Scanning {}:{}", ip, port));

                if let Ok(res) = check_http_rpc(&ip, port, &client, &config).await {
                    let mut f = found.lock().await;
                    *f += 1;
                    pb.println(format!(
                        "{} {:<15} :{} | Height: {} | {}ms",
                        "[HTTP VALID]".bold().green(),
                        ip, port,
                        res.block_height.to_string().yellow(),
                        res.latency_ms
                    ));
                    save_result(output, res).await;
                }
                pb.inc(1);
            }));
        }

        if scan_ws {
            for port in &ws_ports {
                let ip = ip.clone();
                let port = *port;
                let sem = semaphore.clone();
                let config = config.clone();
                let output = output_file.clone();
                let pb = pb.clone();
                let found = found_count.clone();

                handles.push(tokio::spawn(async move {
                    let _permit = sem.acquire().await.unwrap();
                    pb.set_message(format!("WS Checking {}:{}", ip, port));

                    if let Ok(res) = check_ws_rpc(&ip, port, &config).await {
                        let mut f = found.lock().await;
                        *f += 1;
                        pb.println(format!(
                            "{}   {:<15} :{} | Height: {} | {}ms",
                            "[WS VALID]  ".bold().blue(),
                            ip, port,
                            res.block_height.to_string().yellow(),
                            res.latency_ms
                        ));
                        save_result(output, res).await;
                    }
                    pb.inc(1);
                }));
            }
        }
    }

    for handle in handles {
        let _ = handle.await;
    }

    pb.finish_with_message("Done!");
    let duration = start_time.elapsed();
    let total_found = *found_count.lock().await;

    println!("\n{}", "==================================================".dimmed());
    println!("{}  : {:?}", "COMPLETED IN".bold(), duration);
    println!("{}     : {}", "TOTAL FOUND".bold().green(), total_found);
    println!("{} : {}", "SAVED TO".bold(), output_filename.cyan());
    println!("{}", "==================================================".dimmed());

    Ok(())
}

fn ask_input(label: &str, placeholder: &str) -> String {
    print!("{} {} [{}]: ", "??".blue(), label.bold(), placeholder.dimmed());
    io::stdout().flush().unwrap();
    let mut buffer = String::new();
    io::stdin().read_line(&mut buffer).unwrap();
    let input = buffer.trim().to_string();
    if input.is_empty() {
        return String::new();
    }
    input
}

fn parse_ports(input: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in input.split(',') {
        let part = part.trim();
        if part.contains('-') {
            let range: Vec<&str> = part.split('-').collect();
            if range.len() == 2 {
                let start: u16 = range[0].parse()?;
                let end: u16 = range[1].parse()?;
                for p in start..=end { ports.push(p); }
            }
        } else if !part.is_empty() {
            ports.push(part.parse()?);
        }
    }
    Ok(ports)
}

fn parse_masscan_file(path: &str) -> Result<Vec<String>> {
    let file = File::open(path).context("File not found")?;
    let reader = BufReader::new(file);
    let mut ips = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() { continue; }
        if line.starts_with("open") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 { ips.push(parts[3].to_string()); }
        } else {
            ips.push(line.trim().to_string());
        }
    }
    ips.sort(); ips.dedup();
    Ok(ips)
}

async fn check_http_rpc(ip: &str, port: u16, client: &Client, config: &ScannerConfig) -> Result<ScanResult> {
    let url = format!("http://{}:{}", ip, port);
    let start = Instant::now();

    let payload = json!([
        {"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1},
        {"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}
    ]);

    let resp = client.post(&url).json(&payload).send().await?;
    let data: Value = resp.json().await?;

    if let Some(arr) = data.as_array() {
        if arr.len() >= 2 {
            let chain_val = parse_hex_or_int(&arr[0]["result"])?;
            let block_val = parse_hex_or_int(&arr[1]["result"]).unwrap_or(0);

            if chain_val == config.target_chain_id {
                return Ok(ScanResult {
                    ip: ip.to_string(),
                    port,
                    protocol: "HTTP".to_string(),
                    chain_id: chain_val,
                    block_height: block_val,
                    latency_ms: start.elapsed().as_millis(),
                });
            }
        }
    }
    Err(anyhow::anyhow!("Invalid response"))
}

async fn check_ws_rpc(ip: &str, port: u16, config: &ScannerConfig) -> Result<ScanResult> {
    let url = Url::parse(&format!("ws://{}:{}", ip, port))?;
    let start = Instant::now();

    let connect_future = connect_async(url);
    let (mut ws_stream, _) = timeout(Duration::from_secs(config.timeout_sec), connect_future).await??;

    ws_stream.send(Message::Text(json!({"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}).to_string())).await?;
    let msg1 = ws_stream.next().await.ok_or(anyhow::anyhow!("No response"))??;

    let mut chain_id = 0;
    if let Message::Text(text) = msg1 {
        let v: Value = serde_json::from_str(&text)?;
        chain_id = parse_hex_or_int(&v["result"])?;
    }

    if chain_id != config.target_chain_id {
        return Err(anyhow::anyhow!("Wrong ChainID"));
    }

    ws_stream.send(Message::Text(json!({"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":2}).to_string())).await?;
    let msg2 = ws_stream.next().await.ok_or(anyhow::anyhow!("No block response"))??;

    let mut block_height = 0;
    if let Message::Text(text) = msg2 {
        let v: Value = serde_json::from_str(&text)?;
        block_height = parse_hex_or_int(&v["result"]).unwrap_or(0);
    }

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
        return u64::from_str_radix(clean, 16).map_err(|e| anyhow::anyhow!(e));
    }
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    Err(anyhow::anyhow!("Parse error"))
}

async fn save_result(file: Arc<Mutex<File>>, res: ScanResult) {
    let mut f = file.lock().await;
    let prefix = if res.protocol == "WS" { "ws://" } else { "http://" };
    writeln!(f, "{}{}:{}, Chain:{}, Block:{}, Latency:{}ms",
        prefix, res.ip, res.port, res.chain_id, res.block_height, res.latency_ms).unwrap();
}
