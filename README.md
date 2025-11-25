# RETHSCAN

Fast EVM RPC node scanner built with Rust. Scans IP ranges to discover active RPC endpoints matching your target blockchain.

## What it does

Finds working RPC nodes by:
- Taking masscan results as input
- Testing HTTP and WebSocket endpoints
- Filtering by chain ID
- Checking block height and latency
- Saving valid endpoints to file

Useful for finding public nodes, testing infrastructure, or researching network topology.

## Installation
```bash
git clone https://github.com/yourusername/rethscan
cd rethscan
cargo build --release
```

Binary will be in `target/release/rethscan`

## Usage

Run the scanner:
```bash
./rethscan
```

You'll be prompted for:
- **Masscan file path** - Your masscan output (plain text or masscan format)
- **HTTP ports** - Ports to check (e.g., `8545` or `8000-8010`)
- **Chain ID** - Target network (e.g., `1` for Ethereum, `56` for BSC)
- **WebSocket scan** - Whether to also check WS endpoints
- **WS ports** - If enabled, which ports to check

### Example masscan input
```
open tcp 8545 1.2.3.4 1234567890
open tcp 8545 5.6.7.8 1234567891
```

Or just a list of IPs:
```
1.2.3.4
5.6.7.8
```

### Output

Results are saved to `result-[chainid]-[timestamp].txt`:
```
http://1.2.3.4:8545, Chain:1, Block:18234567, Latency:45ms
ws://5.6.7.8:8546, Chain:1, Block:18234568, Latency:67ms
```

## Common Chain IDs

- Ethereum: `1`
- BSC: `56`
- Polygon: `137`
- Arbitrum: `42161`
- Optimism: `10`

## Performance

- Concurrent scanning (200 workers by default)
- 3 second timeout per endpoint
- Progress bar with ETA
- Handles thousands of IPs efficiently

## Dependencies

Main crates used:
- tokio - async runtime
- reqwest - HTTP client
- tokio-tungstenite - WebSocket
- serde_json - JSON handling
- indicatif - progress bars
- colored - terminal colors

## Notes

- Requires masscan output or IP list as input
- Only finds nodes matching your target chain ID
- Respects standard JSON-RPC 2.0 format
- Works with any EVM-compatible chain

## License

MIT

---

Made for blockchain infrastructure research and testing.
