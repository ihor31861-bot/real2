#!/usr/bin/env python3
# crypto_key_analyzer_gui_ready.py
"""
Crypto Key Analyzer — Final stable version with Real-time Callback and GUI stabilization

- Implements rate limiting and retries (403/429) for all network checks.
- Includes a 'callback' mechanism to update the GUI thread in real-time.
- Added time.sleep(0.01) to stabilize GUI updates under heavy load.
"""

import os
import sys
import time
import re
import logging
import hashlib
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

# crypto libs
try:
    from ecdsa import SigningKey, SECP256k1
except Exception:
    raise SystemExit("Please install ecdsa: pip install ecdsa")
try:
    import nacl.signing
except Exception:
    raise SystemExit("Please install pynacl: pip install pynacl")
try:
    import base58
except Exception:
    raise SystemExit("Please install base58: pip install base58")
try:
    from Crypto.Hash import keccak
except Exception:
    raise SystemExit("Please install pycryptodome: pip install pycryptodome")

# optional web3
try:
    from web3 import Web3
except Exception:
    Web3 = None

# ---------------- Config & Logging ----------------
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# Read API keys from environment (recommended)
ETHERSCAN_API_KEY = os.environ.get("ETHERSCAN_API_KEY", "").strip()
INFURA_URL = os.environ.get("INFURA_URL", "").strip()
TRON_API_KEY = os.environ.get("TRON_API_KEY", "").strip()
SOLANA_API_KEY = os.environ.get("SOLANA_API_KEY", "").strip()
BLOCKCYPHER_TOKEN = os.environ.get("BLOCKCYPHER_TOKEN", "").strip()

# Runtime config
REQUEST_TIMEOUT = 10
MAX_WORKERS = 6  # Set higher for faster GUI results

# --- Rate Limiting Configuration ---
RATE_LIMIT_PER_SECOND = 2.0  # Максимум 2 запроса в секунду
REQUESTS_LOG = []            # Список для отслеживания времени последних запросов
MAX_RETRIES = 3              # Максимальное количество попыток при ошибке 429/403

# web3 init (optional)
w3 = None
if INFURA_URL and Web3:
    try:
        w3 = Web3(Web3.HTTPProvider(INFURA_URL, request_kwargs={"timeout": REQUEST_TIMEOUT}))
        logging.info("Web3 initialized via INFURA_URL")
    except Exception as e:
        logging.warning("Web3 init failed: %s", e)
        w3 = None

session = requests.Session()
session.headers.update({"User-Agent": "CryptoKeyAnalyzer/1.0"})


# ---------------- Rate Limiting Logic ----------------

def _rate_limit_wait():
    """Блокирует выполнение, если превышен лимит запросов, или для соблюдения интервала."""
    min_interval = 1.0 / RATE_LIMIT_PER_SECOND
    
    now = time.time()
    REQUESTS_LOG[:] = [t for t in REQUESTS_LOG if t > now - 60]

    if REQUESTS_LOG:
        last_request_time = REQUESTS_LOG[-1]
        elapsed = now - last_request_time
        sleep_time = max(0, min_interval - elapsed)
        if sleep_time > 0:
            time.sleep(sleep_time)
            now = time.time()

    REQUESTS_LOG.append(now)


def rate_limited_request(method, url, **kwargs):
    """Выполняет сетевой запрос с ограничением частоты и повторными попытками."""
    for attempt in range(MAX_RETRIES):
        try:
            _rate_limit_wait()
            logging.debug("Performing request to: %s (Attempt %d)", url, attempt + 1)
            
            response = session.request(method, url, **kwargs)
            
            # Обработка ошибок, требующих повтора
            if response.status_code in (429, 403):
                logging.warning("Rate limit hit or Forbidden (%d) for %s. Retrying in %.1f seconds...", 
                                response.status_code, url, 2 ** attempt)
                if attempt < MAX_RETRIES - 1:
                    time.sleep(2 ** attempt) # Экспоненциальная задержка: 1, 2, 4 сек.
                    continue
            
            response.raise_for_status() # Вызывает исключение для 4xx/5xx ошибок
            return response

        except requests.exceptions.RequestException as e:
            if attempt < MAX_RETRIES - 1:
                logging.warning("Network error for %s: %s. Retrying in %.1f seconds...", 
                                url, e, 2 ** attempt)
                time.sleep(2 ** attempt)
                continue
            logging.error("Final attempt failed for %s: %s", url, e)
            raise 
            
    raise requests.exceptions.RequestException("Max retries exceeded for URL: " + url)


# ---------------- crypto helpers ----------------
def sha256(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def ripemd160(x: bytes) -> bytes:
    h = hashlib.new('ripemd160')
    h.update(x)
    return h.digest()


def keccak256(x: bytes) -> bytes:
    k = keccak.new(digest_bits=256)
    k.update(x)
    return k.digest()


def to_hex_clean(s: str) -> str:
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        s = s[2:]
    return s


def private_hex_to_bytes(hex_s: str):
    h = to_hex_clean(hex_s)
    try:
        b = bytes.fromhex(h)
    except Exception:
        logging.debug("private_hex_to_bytes: invalid hex input")
        return None
    if len(b) > 32:
        b = b[-32:]
    elif len(b) < 32:
        b = b.rjust(32, b'\x00')
    return b


def derive_addresses(private_key_bytes: bytes):
    """
    Returns dict of network -> address (or None)
    Networks: Ethereum, Bitcoin, TRON, Solana, Litecoin, Dogecoin
    """
    results = {}
    # Ethereum (secp256k1)
    try:
        sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
        vk = sk.get_verifying_key().to_string()  # 64 bytes X||Y
        pub_uncompressed = b'\x04' + vk
        eth_addr = "0x" + keccak256(pub_uncompressed[1:])[-20:].hex()
        results['Ethereum'] = eth_addr
    except Exception as e:
        logging.debug("Ethereum derive error: %s", e)
        results['Ethereum'] = None

    # Bitcoin / Litecoin / Dogecoin / TRON (compressed pubkey from secp256k1)
    try:
        sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
        vk = sk.get_verifying_key().to_string()
        x = vk[:32]; y = vk[32:]
        prefix = b'\x02' if (y[-1] & 1) == 0 else b'\x03'
        pub_compressed = prefix + x

        # BTC P2PKH
        h = ripemd160(sha256(pub_compressed))
        btc_addr = base58.b58encode_check(b'\x00' + h).decode()
        results['Bitcoin'] = btc_addr

        # LTC legacy P2PKH (0x30)
        ltc_addr = base58.b58encode_check(b'\x30' + h).decode()
        results['Litecoin'] = ltc_addr

        # Dogecoin (0x1e)
        doge_addr = base58.b58encode_check(b'\x1e' + h).decode()
        results['Dogecoin'] = doge_addr

        # TRON: keccak256 of uncompressed pubkey (skip 0x04), last 20 bytes, prepend 0x41
        pub_uncompressed = b'\x04' + vk
        k = keccak256(pub_uncompressed[1:])
        addr20 = k[-20:]
        tron_addr_bytes = b'\x41' + addr20
        tron_addr = base58.b58encode_check(tron_addr_bytes).decode()
        results['TRON'] = tron_addr
    except Exception as e:
        logging.debug("SECP256K1 derive error: %s", e)
        # Preserve results if one part failed but others succeeded
        results['Bitcoin'] = results.get('Bitcoin', None)
        results['Litecoin'] = results.get('Litecoin', None)
        results['Dogecoin'] = results.get('Dogecoin', None)
        results['TRON'] = results.get('TRON', None)

    # Solana (ED25519)
    try:
        signing_key = nacl.signing.SigningKey(private_key_bytes)
        verify_key = signing_key.verify_key
        solana_address = base58.b58encode(bytes(verify_key)).decode()
        results['Solana'] = solana_address
    except Exception as e:
        logging.debug("Solana derive error: %s", e)
        results['Solana'] = None

    return results


# ----------------- Balance checkers (with logging & safe fallbacks) -----------------
def check_btc_balance(address: str) -> float:
    """Blockstream primary, blockchain.info fallback. Returns BTC as float."""
    if not address: return 0.0
    try:
        url = f"https://blockstream.info/api/address/{address}"
        r = rate_limited_request("GET", url, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        chain = data.get('chain_stats', {})
        funded = int(chain.get('funded_txo_sum', 0))
        spent = int(chain.get('spent_txo_sum', 0))
        sat_balance = funded - spent
        return sat_balance / 1e8
    except Exception as e:
        logging.debug("Blockstream check failed for %s: %s, trying fallback", address, e)

    try:
        url2 = f"https://blockchain.info/q/addressbalance/{address}"
        r2 = rate_limited_request("GET", url2, timeout=REQUEST_TIMEOUT)
        r2.raise_for_status()
        return int(r2.text) / 1e8
    except Exception as e:
        logging.warning("Blockchain.info fallback failed for %s: %s", address, e)
    return 0.0


def check_ltc_balance(address: str) -> float:
    if not address: return 0.0
    # SoChain public
    try:
        url = f"https://sochain.com/api/v2/get_address_balance/LTC/{address}"
        r = rate_limited_request("GET", url, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        return float(data.get('data', {}).get('balance', 0.0))
    except Exception as e:
        logging.debug("SoChain LTC check failed for %s: %s, trying fallback", address, e)

    # BlockCypher fallback only if token present
    if BLOCKCYPHER_TOKEN:
        try:
            url = f"https://api.blockcypher.com/v1/ltc/main/addrs/{address}/balance?token={BLOCKCYPHER_TOKEN}"
            r = rate_limited_request("GET", url, timeout=REQUEST_TIMEOUT)
            r.raise_for_status()
            data = r.json()
            return data.get('balance', 0) / 1e8
        except Exception as e:
            logging.warning("BlockCypher LTC with token failed for %s: %s", address, e)
    return 0.0


def check_doge_balance(address: str) -> float:
    if not address: return 0.0
    try:
        url = f"https://dogechain.info/api/v1/address/balance/{address}"
        r = rate_limited_request("GET", url, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        return float(data.get('balance', 0))
    except Exception as e:
        logging.warning("Dogechain DOGE check failed for %s: %s", address, e)
    return 0.0


def check_tron_balance(address: str) -> float:
    if not address: return 0.0
    try:
        if TRON_API_KEY:
            # TronGrid (preferred when key available)
            url = f"https://api.trongrid.io/v1/accounts/{address}"
            headers = {"TRON-PRO-API-KEY": TRON_API_KEY}
            r = rate_limited_request("GET", url, headers=headers, timeout=REQUEST_TIMEOUT)
            if r.ok:
                data = r.json()
                if isinstance(data, dict) and data.get('data'):
                    acc = data['data'][0]
                    bal = acc.get('balance', 0)
                    return float(bal) / 1e6
        # fallback to tronscan public API
        url2 = f"https://apilist.tronscan.org/api/account?address={address}"
        r2 = rate_limited_request("GET", url2, timeout=REQUEST_TIMEOUT)
        r2.raise_for_status()
        data2 = r2.json()
        bal = data2.get('balance') or data2.get('latestBalance') or 0
        return float(bal) / 1e6
    except Exception as e:
        logging.warning("TRON check failed for %s: %s", address, e)
    return 0.0


def check_solana_balance(address: str) -> float:
    if not address: return 0.0
    try:
        if SOLANA_API_KEY:
            url = f"https://mainnet.helius-rpc.com/?api-key={SOLANA_API_KEY}"
        else:
            url = "https://api.mainnet-beta.solana.com"
        payload = {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address]}
        r = rate_limited_request("POST", url, json=payload, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        return data.get('result', {}).get('value', 0) / 1e9
    except Exception as e:
        logging.warning("Solana check failed for %s: %s", address, e)
    return 0.0


def check_eth_balance(address: str) -> float:
    if not address: return 0.0
    try:
        if ETHERSCAN_API_KEY:
            url = (f"https://api.etherscan.io/api"
                   f"?module=account&action=balance&address={address}&tag=latest&apikey={ETHERSCAN_API_KEY}")
            r = rate_limited_request("GET", url, timeout=REQUEST_TIMEOUT)
            r.raise_for_status()
            data = r.json()
            res = data.get('result')
            if res is not None:
                return int(res) / 1e18
        if w3:
            if w3.isConnected():
                b = w3.eth.get_balance(address)
                return float(w3.fromWei(b, 'ether'))
    except Exception as e:
        logging.warning("ETH check failed for %s: %s", address, e)
    return 0.0


def check_balances_for_derived(derived: dict):
    """Performs all required network checks."""
    out = {}
    
    if derived.get('Bitcoin'):
        out['Bitcoin'] = check_btc_balance(derived['Bitcoin'])
    if derived.get('Litecoin'):
        out['Litecoin'] = check_ltc_balance(derived['Litecoin'])
    if derived.get('Dogecoin'):
        out['Dogecoin'] = check_doge_balance(derived['Dogecoin'])
    if derived.get('TRON'):
        out['TRON'] = check_tron_balance(derived['TRON'])
    if derived.get('Solana'):
        out['Solana'] = check_solana_balance(derived['Solana'])
    if derived.get('Ethereum'):
        out['Ethereum'] = check_eth_balance(derived['Ethereum'])
    return out


# ----------------- Improved parser for private-key lines -----------------
HEX_RE = re.compile(r'^(?:0x)?([0-9a-fA-F]{64,128})$')


def parse_line_allow_label(line: str):
    """Parse "label hex" or just "hex". Returns (label, hex64) or (None, None)."""
    if not line: return None, None
    parts = line.strip().split()
    last = parts[-1]
    m = HEX_RE.match(last)
    if m:
        raw = m.group(1)
        hex64 = raw[-64:]
        label = " ".join(parts[:-1]) if len(parts) > 1 else ""
        return label, hex64.lower()
    joined = "".join(parts)
    m2 = HEX_RE.match(joined)
    if m2:
        raw = m2.group(1)
        hex64 = raw[-64:]
        return "", hex64.lower()
    return None, None


# ----------------- Processing privkeys (GUI-friendly) -----------------
def process_single_privkey(label, hexkey):
    """Processes a single key and returns a list of result dicts."""
    pkb = private_hex_to_bytes(hexkey)
    if not pkb:
        return [{
            "label": label, "priv_preview": hexkey[:16] + "...", "network": "Invalid",
            "address": "", "balance": 0.0, "priv_hex": hexkey
        }]
    
    derived = derive_addresses(pkb)
    balances = check_balances_for_derived(derived) 
    
    entries = []
    order = ['Ethereum', 'Bitcoin', 'TRON', 'Solana', 'Litecoin', 'Dogecoin']
    for net in order:
        addr = derived.get(net)
        if addr:
            bal = balances.get(net, 0.0) or 0.0
            entries.append({
                "label": label,
                "priv_preview": (hexkey[:16] + "...") if len(hexkey) > 16 else hexkey,
                "network": net,
                "address": addr,
                "balance": bal,
                "priv_hex": hexkey
            })
    
    if not entries:
        entries.append({
            "label": label, "priv_preview": hexkey[:16] + "...", "network": "Unknown",
            "address": "", "balance": 0.0, "priv_hex": hexkey
        })
    return entries


def process_file_privkeys(path, max_workers=MAX_WORKERS, callback=None):
    """
    Main processing function, now supports real-time updates via callback.
    Returns a dictionary of all results upon completion.
    """
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = [ln.strip() for ln in f if ln.strip()]
    except Exception as e:
        logging.exception("Failed to open keys file: %s", e)
        return {}

    tasks = []
    for ln in lines:
        label, key = parse_line_allow_label(ln)
        if not key:
            logging.debug("Skipping non-hex line: %s", ln)
            continue
        tasks.append((label or "", key))

    results = {}
    total = len(tasks)
    if total == 0:
        logging.info("No valid private keys found in file.")
        return results

    # Используется ThreadPoolExecutor для параллельной обработки ключей
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_map = {ex.submit(process_single_privkey, label, key): (label, key) for (label, key) in tasks}
        processed = 0
        for fut in as_completed(future_map):
            processed += 1
            label, key = future_map[fut]
            try:
                rows = fut.result()
            except Exception as e:
                logging.exception("Error processing key: %s", e)
                rows = [{
                    "label": label, "priv_preview": key[:16] + "...", "network": "ERR",
                    "address": "", "balance": 0.0, "priv_hex": key
                }]
            
            for idx, row in enumerate(rows):
                uniq = f"{row.get('priv_hex')}_{row.get('network')}_{processed}_{idx}"
                results[uniq] = row
                
                # === ОТПРАВКА ПРОГРЕССА В GUI ===
                if callback:
                    callback(processed, total, row)
                    # ДОБАВЛЕНА ПАУЗА ДЛЯ СТАБИЛИЗАЦИИ GUI TKINTER
                    time.sleep(0.01) 
                # =================================
                
                logging.info("[%d/%d] Result for %s on %s (Balance: %.8f)", processed, total, row.get('priv_preview'), row.get('network'), row.get('balance', 0.0))
    
    return results


# ----------------- CLI main (for execution without GUI) -----------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python crypto_key_analyzer_gui_ready.py keys.txt")
        sys.exit(1)
    
    path = sys.argv[1]
    logging.warning("You are about to process private keys. Ensure your environment is secure. Network requests are rate-limited.")
    
    results = process_file_privkeys(path, max_workers=MAX_WORKERS)  

    # Save CSV of results
    out_csv = f"derived_balances_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    try:
        with open(out_csv, 'w', encoding='utf-8') as f:
            f.write("label,network,address,balance,priv_preview,priv_hex\n")
            for _, d in results.items():
                label_clean = str(d.get('label','')).replace(',', ';')
                f.write(f"{label_clean},{d.get('network','')},{d.get('address','')},{d.get('balance',0)},{d.get('priv_preview','')},{d.get('priv_hex','')}\n")
        logging.info("Saved CSV: %s", out_csv)
    except Exception as e:
        logging.exception("Failed to save CSV: %s", e)


if __name__ == "__main__":
    main()