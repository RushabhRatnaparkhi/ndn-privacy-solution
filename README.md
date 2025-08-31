# NDN Cache Privacy Solution

This project implements a Named Data Networking (NDN) privacy solution that protects user privacy in NDN caches using name transformation (HMAC) and content encryption (AES-GCM).

## Overview

The simulation demonstrates how to:
1. Transform content names using HMAC to make them unreadable
2. Encrypt content using AES-GCM for confidentiality
3. Maintain NDN's caching benefits while protecting privacy
4. Prevent attackers from learning user interests by inspecting caches

## Features

- **Name Privacy**: Uses HMAC-SHA256 to transform content names
- **Content Privacy**: Uses AES-GCM for content encryption
- **Network Simulation**: Full ndnSIM simulation with:
  - Multiple consumers
  - Producer with content store
  - Router with caching
  - Attacker demonstration
- **Cache Functionality**: Demonstrates both cache miss and cache hit scenarios

## Requirements

- ndnSIM 2.8 or later
- OpenSSL for cryptographic operations
- C++11 or later compiler

## Building and Running

1. Copy `ndn-privacy-simulation.cc` to your ndnSIM's `scratch` directory:
   ```bash
   cp ndn-privacy-simulation.cc /path/to/ndnSIM/ns-3/scratch/
   ```

2. Build the simulation:
   ```bash
   cd /path/to/ndnSIM/ns-3
   ./waf build
   ```

3. Run the simulation:
   ```bash
   ./waf --run=ndn-privacy-simulation
   ```

## Simulation Components

1. **Consumers**: Request content using transformed names
2. **Producer**: Serves encrypted content under transformed names
3. **Router**: Caches encrypted content with transformed names
4. **Attacker**: Demonstrates cache inspection and privacy protection

## Example Output

```
[KeyManager] Generated separate keys for name transformation and content encryption.
[Producer  ] Online. Content inventory is ready.
--- SCENARIO 1: First-time request (Cache Miss) ---
[Consumer-0] Starting request for original name: '/movies/classic/casablanca.mkv'
[Consumer-0] Transformed name to: 'e78fe3c2b93a1a9...'
[Producer  ] Found original content: 'Here's looking at you, kid.'
[Producer  ] Content encrypted. Sending Data packet back to the router.
[Consumer-0] Successfully decrypted content: 'Here's looking at you, kid.'
[Attacker  ] SUCCESS! I can see the names of all cached items:
             - /e78fe3c2b93a1a96eae9ab0b9ea4a50e32b6f01506bc63639...
[Attacker  ] CONCLUSION: The names are meaningless. I can't tell what users are watching.
--- SCENARIO 2: A second consumer requests the SAME content (Cache Hit) ---
[Consumer-1] Successfully decrypted content: 'Here's looking at you, kid.'
```

## Architecture

The simulation implements a complete NDN privacy solution with:

1. **Cryptographic Layer**:
   - `SymmetricKeyManager`: Handles name transformation and content encryption
   - HMAC-SHA256 for name privacy
   - AES-GCM for content confidentiality

2. **NDN Components**:
   - `SecureConsumer`: Transforms names and decrypts content
   - `SecureProducer`: Serves content under transformed names
   - Standard NDN Router with caching
   - `Attacker`: Demonstrates privacy by inspecting cache

3. **Network Topology**:
   ```
   Consumer1 ←→ Router ←→ Producer
               ↑
           Consumer2
   ```

## License

MIT License - Feel free to use and modify for your research!

