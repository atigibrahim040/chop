"""Proxy profiler. Scrapes public lists, tests each proxy, saves encrypted stock."""
import asyncio
import concurrent.futures
import os
import time

import requests

from .config import STOCK_PATH, BASE_PROXIES_PATH
from .crypto_store import save, load

SOURCES = {
    "HTTP": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    ],
    "SOCKS4": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
    ],
    "SOCKS5": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    ],
}

TEST_URL = "https://www.google.com/generate_204"
TIMEOUT = 7
WORKERS = 100
STABILITY = 5

def _fetch(url):
    try:
        r = requests.get(url, timeout=20, headers={"User-Agent": "chop-profiler/1.0"})
        if r.status_code == 200:
            return r.text.splitlines()
    except Exception:
        pass
    return []

def _collect():
    seen = {}
    for proto, urls in SOURCES.items():
        for u in urls:
            for line in _fetch(u):
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                try:
                    h, p = line.rsplit(":", 1)
                    p = int(p)
                    if 1 <= p <= 65535:
                        k = f"{h}:{p}"
                        if k not in seen:
                            seen[k] = {"host": h, "port": p, "protocol": proto}
                except Exception:
                    continue
    # merge base_proxies.txt
    if os.path.exists(BASE_PROXIES_PATH):
        with open(BASE_PROXIES_PATH, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if "://" in line:
                    line = line.split("://", 1)[1]
                if ":" not in line:
                    continue
                try:
                    h, p = line.rsplit(":", 1)
                    p = int(p)
                    k = f"{h}:{p}"
                    if k not in seen:
                        seen[k] = {"host": h, "port": p, "protocol": "HTTP"}
                except Exception:
                    continue
    return list(seen.values())

def _proxy_url(host, port, proto):
    return f"{proto.lower()}://{host}:{port}"

def _test(item):
    url = _proxy_url(item["host"], item["port"], item["protocol"])
    proxies = {"http": url, "https": url}
    t0 = time.perf_counter()
    try:
        r = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT, allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0"})
        lat = time.perf_counter() - t0
        if r.status_code in (200, 204, 301, 302):
            # stability quick test
            ok = 0
            for _ in range(STABILITY):
                try:
                    rr = requests.get(TEST_URL, proxies=proxies, timeout=4)
                    if rr.status_code in (200, 204):
                        ok += 1
                except Exception:
                    pass
            result = "GOOD" if ok >= 4 and lat < 3 else ("LIMITED" if ok >= 2 else "DEAD")
            return {
                "proxy": f"{item['host']}:{item['port']}",
                "protocol": item["protocol"],
                "latency": round(lat, 3),
                "stability": ok,
                "result": result,
            }
    except Exception:
        pass
    return {
        "proxy": f"{item['host']}:{item['port']}",
        "protocol": item["protocol"],
        "latency": None,
        "stability": 0,
        "result": "DEAD",
    }

def run():
    print("[*] collecting sources...")
    items = _collect()
    print(f"[+] {len(items)} unique proxies")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = [ex.submit(_test, i) for i in items]
        done = 0
        for f in concurrent.futures.as_completed(futs):
            done += 1
            try:
                results.append(f.result())
            except Exception:
                pass
            if done % 100 == 0:
                print(f"[{done}/{len(items)}]")
    good = sum(1 for r in results if r["result"] == "GOOD")
    lim = sum(1 for r in results if r["result"] == "LIMITED")
    dead = sum(1 for r in results if r["result"] == "DEAD")
    payload = {
        "generated": int(time.time()),
        "counts": {"total": len(results), "good": good, "limited": lim, "dead": dead},
        "proxies": results,
    }
    save(STOCK_PATH, payload)
    print(f"[+] saved: GOOD={good} LIMITED={lim} DEAD={dead} -> {STOCK_PATH}")

if __name__ == "__main__":
    run()
