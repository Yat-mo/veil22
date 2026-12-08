#!/usr/bin/env python3
"""Fetch official APNIC delegated CN IPv4 & IPv6 allocations and pack them into
compact delta-varint gzip tables embedded into pkg/router via //go:embed.

Re-run anytime to refresh China GeoIP ranges:
    python3 pkg/router/gen_cnip.py
"""

import gzip
import ipaddress
import os
import struct
import urllib.request

URLS = [
    "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest",
    "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
]

OUT_DIR = os.path.dirname(os.path.abspath(__file__))


def encode_uvarint(n: int, out: bytearray) -> None:
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def fetch_apnic() -> str:
    last_err = None
    for url in URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "veil22-geoip/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read().decode("ascii", errors="ignore")
                if "apnic|CN|ipv4|" in data:
                    print(f"Fetched {len(data):,} bytes from {url}")
                    return data
        except Exception as e:
            last_err = e
            print(f"Warn: {url} failed: {e}")
    raise RuntimeError(f"All APNIC URLs failed: {last_err}")


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ranges.sort()
    merged = [ranges[0]]
    for s, e in ranges[1:]:
        ps, pe = merged[-1]
        if s <= pe + 1:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def main() -> None:
    text = fetch_apnic()
    v4: list[tuple[int, int]] = []
    v6_prefixes: list[tuple[int, int]] = []  # (hi64, prefix_len) for /<=64

    for line in text.splitlines():
        if not line.startswith("apnic|CN|"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        typ, start_str, val_str, status = parts[2], parts[3], parts[4], parts[6]
        if status not in ("allocated", "assigned"):
            continue
        if typ == "ipv4":
            start = int(ipaddress.IPv4Address(start_str))
            count = int(val_str)
            if count > 0:
                v4.append((start, start + count - 1))
        elif typ == "ipv6":
            plen = int(val_str)
            if 1 <= plen <= 64:
                net = ipaddress.IPv6Network(f"{start_str}/{plen}", strict=False)
                hi64 = int(net.network_address) >> 64
                mask = ((1 << 64) - 1) ^ ((1 << (64 - plen)) - 1)
                v6_prefixes.append((hi64 & mask, (hi64 & mask) + ((1 << (64 - plen)) - 1)))

    v4_merged = merge_ranges(v4)
    v6_merged = merge_ranges(v6_prefixes)

    # Pack IPv4: [uvarint count] + for each (start, end): [uvarint delta_start, uvarint len_minus_1]
    buf4 = bytearray()
    encode_uvarint(len(v4_merged), buf4)
    prev = 0
    for s, e in v4_merged:
        encode_uvarint(s - prev, buf4)
        encode_uvarint(e - s, buf4)
        prev = e + 1
    out4 = os.path.join(OUT_DIR, "cn_ipv4.bin.gz")
    with gzip.GzipFile(out4, "wb", compresslevel=9, mtime=0) as f:
        f.write(buf4)

    # Pack IPv6 top-64 ranges: [uvarint count] + [big-endian uint64 start, uint64 end] (delta-varint)
    buf6 = bytearray()
    encode_uvarint(len(v6_merged), buf6)
    prev6 = 0
    for s, e in v6_merged:
        encode_uvarint(s - prev6, buf6)
        encode_uvarint(e - s, buf6)
        prev6 = e + 1
    out6 = os.path.join(OUT_DIR, "cn_ipv6.bin.gz")
    with gzip.GzipFile(out6, "wb", compresslevel=9, mtime=0) as f:
        f.write(buf6)

    total_v4_ips = sum(e - s + 1 for s, e in v4_merged)
    print(f"CN IPv4: {len(v4)} raw -> {len(v4_merged)} merged ranges ({total_v4_ips:,} IPs), {os.path.getsize(out4):,} bytes gz")
    print(f"CN IPv6: {len(v6_prefixes)} raw -> {len(v6_merged)} merged /<=64 ranges, {os.path.getsize(out6):,} bytes gz")


if __name__ == "__main__":
    main()
