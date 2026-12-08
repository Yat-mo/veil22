# Veil22

**Veil22** 是參考 **Shadowsocks 2022 (`SIP022` / `SIP023`)** 密碼學與極簡架構，並融合 **XTLS/REALITY**、**ShadowTLS v3**、**AnyTLS** 及 **XTLS-Vision** 核心思想實作的新一代抗封鎖代理協議（Go 1.24）。

完整協議格式、密碼學細節與誠實安全邊界見 [SPEC.md](./SPEC.md)。

## 核心特性

1. **零改動真實 TLS 1.3 握手借用（免域名、免憑證）**：使用 `uTLS` 模擬真實瀏覽器（Chrome 133 `X25519MLKEM768`、Firefox、Safari、iOS）與真實誘餌 HTTPS 站點完成完整 TLS 1.3 握手，無需 fork Go `crypto/tls`。
2. **零開銷 `ServerRandom` XOR 防主動劫持（修復 Aparecium 缺陷 #1）**：不像 ShadowTLS v3 在 `ServerFinished` 上額外插入 4B HMAC（導致長度從 53/69B 膨脹至 57/73B 被 [Aparecium](https://github.com/XTLS/Xray-core/issues/4778) 識別），Veil22 僅原地 XOR 32B `ServerHello.Random`（**0 位元組增減**）。若遭中間人劫持至真實誘餌站點，客戶端即時察覺並送出良性 HTTP 掩護請求後優雅 `close_notify` 關閉，不觸發 `bad_record_mac`。
3. **真實 `NewSessionTicket` 完整透傳（修復 Aparecium 缺陷 #2）**：`ClientFinished` 原樣送達誘餌站點，伺服器在切換寬限窗內原樣透傳誘餌產生的真實 `NewSessionTicket`，客戶端以記憶體擷取的 `SERVER_TRAFFIC_SECRET_0` 密碼學驗證每條透傳 ticket。
4. **SS-2022 級身份與抗重放**：`ClientHello.SessionID` 32B `AES-256-GCM` 認證（`X25519` ECDH + `iPSK` + 完整 `ClientHello` AAD）、單埠多用戶 `uPSK`、±30s 時間窗與 60s **精確抗重放表**（零 Bloom Filter 誤報，且僅於 AEAD 通過後入表防記憶體洪泛）。失敗連線一律零預言機透明 TCP splice 至誘餌站點。
5. **前向保密 + 後量子混合金鑰交換**：切換階段執行獨立臨時 **`X25519 + ML-KEM-768`**（Go 1.24 標準庫 `crypto/mlkem`）+ `uPSK` 混合派生，並支援長連線自動單向棘輪輪換 (`cmdRekey`)。
6. **抗 TLS-in-TLS 多路復用與雙向動態整形**：7B 幀頭多路復用（TCP 半關閉 + 原生 `UDP-over-TCP` + 信用窗口流控 `cmdWindow`）、LIFO 空閒會話池（含 `minIdleSessions` 預熱與冷啟動撥號合併）、雙向聲明式分片/填充（伺服器可熱下發更新），以及復用會話上的內層 TLS 握手包感知拆分。
7. **雙傳輸模式**：
   - `phantom-tls`（預設）：中國大陸直連穿越 GFW 使用。
   - `direct-aead`（可選）：無 TLS SNI，供專線 / IX / CNIX 內地中繼前置使用，附 SS-2022 單次讀取與統一 `FIN+drain` / `RST` 關閉策略。
8. **內建分流路由（v1.2.0，`global` / `rule` / `direct`）**：`pkg/router/` 內嵌 APNIC 中國大陸 IPv4/IPv6 全量段與常見大陸域名表；`rule` 模式下私網、大陸域名/IP 與可選的大陸服務組（Apple / Microsoft / 遊戲平台 / Synology）直連，海外及未知目標的 TCP / UDP / DNS 全部走加密隧道；大陸域名 DNS 查詢改以直連 DNS 解析並快取答案，避免 DNS 污染；可選 QUIC 封鎖與廣告域名 NXDOMAIN；支援自訂規則與本機控制 API `POST /route` 免重連熱切換。

## 主流協議對比

| 維度 | 裸 SS-2022 | ShadowTLS v3 | REALITY | AnyTLS | **Veil22 (`phantom-tls`)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 免域名 / 免憑證 | ✅ | ✅ | ✅ | ❌ | **✅** |
| USENIX'23 首包豁免 | ❌ | ✅ | ✅ | ✅ | **✅ (`Ex5 TLS`)** |
| 無需 fork `crypto/tls` | ✅ | ✅ | ❌ | ✅ | **✅** |
| `ServerFinished` 0B 誤差 | N/A | ❌ (+4B) | 需模擬填充 | ✅ | **✅（真站原樣）** |
| 握手後 `NewSessionTicket` | N/A | ❌ | 需探測模擬 | ✅ | **✅（真站透傳 + 驗證）** |
| 主動 MITM 劫持防護 | N/A | ✅ (染色) | ✅ (臨時證書) | ✅ (真證書) | **✅ (`ServerRandom` XOR)** |
| 前向保密 + 後量子 | ❌ | ❌ (靠內層) | ✅ | ✅ | **✅ (`X25519 + ML-KEM-768`)** |
| 內建多路復用 + 流控 + 動態填充 | ❌ | ❌ | 需搭 Vision | ✅ (無流控) | **✅** |

## 實證測試與審計結果（Go 1.24.2 / darwin-arm64）

```bash
go test -race -v -count=1 ./...
```

- **USENIX Security '23 全加密檢測（Algorithm 1）**：裸隨機 256B 首包被攔 **99/100**；Veil22 Chrome 133 `ClientHello`（`1760B`、`popcount=3.623 bits/B`）**100% 透過 `Ex5(TLS)` 豁免**。
- **Aparecium 握手與 NST 審計**（對比直連本地 Go 1.24 TLS 1.3 `X25519MLKEM768` 誘餌）：
  - `ServerHello`: `1210B` vs `1210B`（**0B 誤差**）
  - `ChangeCipherSpec`: `1B` vs `1B`（**0B 誤差**）
  - `EncryptedExtensions`: `38B` vs `38B`（**0B 誤差**）
  - `Certificate`: `449B` vs `449B`（**0B 誤差**）
  - `ServerFinished`: `53B` vs `53B`（**0B 誤差**，無 ShadowTLS v3 +4B 膨脹）
  - `NewSessionTicket`: `139B` vs `139B`（**0B 誤差**，客戶端密碼學驗真通過）
- **隱蔽欄位熵值（40 次握手、各 1280B）**：`SessionID` `H = 7.835 / 8.0`；遮罩後 `ServerRandom` `H = 7.856 / 8.0`。
- **TLS-in-TLS 整形審計**：於同一復用會話連續發送 `20 × 517B` 內層 TLS `ClientHello` → 輸出 `87` 條外層 `0x17 03 03` 記錄、`51` 種不同長度、精確未填充長度 (`540B`) 命中 **`0` 次**。
- **對抗性測試**：全部通過（正常 HTTPS 探測返回真站 200、1-byte 非 TLS 探測即時回落、時鐘偏移/錯密鑰/未知用戶回落且客戶端送出良性掩護 GET、`ClientHello` 重放被拒並透明回落、未認證洪泛 0 污染重放表、MITM 直導誘餌站點偵測、`ServerRandom` 翻轉 1-bit 與標準 Chrome 同樣報錯、`ClientHello` 篡改被 AAD 攔截、資料記錄篡改回傳精確 `24B` 加密 TLS 1.3 Alert）。
- **單流迴環吞吐（v1.1，無 `-race`，TLS 1.3 封裝 + 多路復用 + 8 MiB 流控窗 + `sync.Pool` 零拷貝快速路徑，32 MiB）**：
  - `aes-128-gcm`：`1237.4 MiB/s`（`9.67 Gbps`）
  - `aes-256-gcm`：`1660.0 MiB/s`（`12.97 Gbps`）
  - `chacha20-poly1305`：`658.3 MiB/s`（`5.14 Gbps`）
- **160ms 跨境高延遲模擬（單流 4 MiB）**：
  - 舊 `512 KiB` 流控窗：`2.86 MiB/s`
  - 新 `8 MiB` 流控窗：**`45.62 MiB/s`（快 15.94 倍）**

## VPS 一鍵安裝（Linux `amd64` / `arm64`）

```bash
# 預設安裝（phantom-tls 直連抗封鎖，TCP 443，自動測誘餌站、生成金鑰並啟用 systemd）
curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash

# 自訂獨立埠與誘餌域名（不影響 VPS 原有服務）
curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- \
  --port 8443 --sni www.microsoft.com --open-firewall

# 專線 / IX 中繼模式（無 TLS SNI，勿裸連 GFW）
curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- \
  --mode direct-aead --port 10448 --open-firewall

# 升級（保留原本金鑰與設定）／ 查看連結 ／ 卸載
curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- --upgrade
sudo cat /etc/veil22/client.uri
curl -fsSL https://raw.githubusercontent.com/Yat-mo/veil22/main/install.sh | sudo bash -s -- --uninstall
```

腳本會自動驗證 `SHA256SUMS.txt`、檢查埠口是否被佔用、建立無特權系統用戶 `veil22` 並以最小權限 `systemd` 加固運行（`ProtectSystem=strict`、`NoNewPrivileges=true`、僅 `<1024` 埠授予 `CAP_NET_BIND_SERVICE`）。

## 輕量客戶端下載（[GitHub Releases](https://github.com/Yat-mo/veil22/releases/latest)）

可直接從 [Latest Release](https://github.com/Yat-mo/veil22/releases/latest) 下載預編譯產物（含 `SHA256SUMS.txt`），或在本機用 `build.sh` 重編：

### macOS 原生選單列 App — `Veil22-macos-arm64.zip`（`Veil22.app`，8.1 MB）
- 純 SwiftUI + AppKit（`852 KB`）內嵌 `darwin/arm64` 引擎（`7.3 MB`），零 Electron、無 Dock 圖示。
- 功能：多節點 `veil22://` 剪貼簿匯入、即時上下行速度／流量／一鍵 Ping 測速、並發外層連線（`1/2/4/8`）、單流窗口（`4M/8M/16M`）、**允許區域網連線（供 iPhone 小火箭接駁）**、**預設關閉的手動系統代理開關**（斷開或退出自動還原）、脫敏執行日誌。
- 啟動：直接雙擊 `dist/Veil22.app`（或拖入 `/Applications`）。重編：`./clients/macos/build.sh`。

### Android 輕量 APK — `dist/veil22-android-arm64.apk`（4.3 MB）
- `classes.dex` 僅 `50 KB`，內嵌 `lib/arm64-v8a/libveil22.so`（靜態 ARM64 ELF + `gVisor` `tun2socks`，64 KB `PT_LOAD` 對齊，已使用本機 Android Debug keystore 進行 v2+v3 簽章）。
- 內建 Android 相容層：自動擷取系統 Wi-Fi/5G DNS（無 `/etc/resolv.conf` 亦可解析域名 VPS），自動載入 `/apex/com.android.conscrypt/cacerts` 與 `/system/etc/security/cacerts` 驗證真誘餌憑證。
- **雙模式一鍵切換**：
  - **全局 VPN (TUN)**：原生 `VpnService` 經抽象 Unix Socket (`SCM_RIGHTS`) 傳遞 TUN fd 給內嵌 `gVisor`（4MB TCP 收發緩衝），並用 `addDisallowedApplication` 排除自身 UID 杜絕迴圈。
  - **本地代理模式（極速 / Bettbox 前置）**：零 TUN 開銷，僅開 `127.0.0.1:10808`（SOCKS5 + HTTP），直接給 Bettbox / Clash / 瀏覽器接駁。
- 安裝：傳到手機直接安裝，或 `adb install -r dist/veil22-android-arm64.apk`。重編：`./clients/android/build.sh`。

## 快速使用

```bash
# 編譯
cd veil22
go build -o veil22 ./cmd/veil22

# 1. 生成金鑰對、PSK 與分享連結（加 -multi 額外產生獨立用戶 uPSK）
./veil22 keygen -server YOUR_IP:443 -sni www.microsoft.com

# 2. 部署前先審計候選誘餌站點（檢查 TLS 1.3、H2 ALPN、RTT、NST）
./veil22 audit -decoy www.microsoft.com:443

# 3. 啟動服務端（參考 examples/server.json）
./veil22 server -c server.json

# 4. 啟動客戶端（單埠同時提供 SOCKS5 TCP/UDP + HTTP CONNECT 代理）
./veil22 client -c client.json
# 或直接用 URI：
./veil22 client -uri "veil22://..." -l 127.0.0.1:1080
```

## 目錄結構

- [SPEC.md](./SPEC.md) — 正式協議規範、金鑰派生與安全邊界
- `cmd/veil22/` — 單一 CLI（`keygen` / `server` / `client` / `audit` / `version`）
- `pkg/crypto/` — `BLAKE3` KDF、`X25519`、`ML-KEM-768`、AEAD、精確 60s 抗重放表與滑動視窗
- `pkg/tlsrecord/` — 嚴格 TLS 1.3 記錄與 `ClientHello`/`ServerHello` 解析、RFC 8446 §7.1 金鑰派生
- `pkg/transport/` — `phantom-tls`、`direct-aead`、加密記錄層、零預言機回落拼接
- `pkg/mux/` — 7B 幀多路復用、信用窗口流控、自動棘輪 `rekey`、LIFO 空閒會話池
- `pkg/padding/` — 聲明式雙向動態填充與內層 TLS 握手包拆分
- `pkg/socks5/` — 本地 SOCKS5（`CONNECT` + `UDP ASSOCIATE`）+ HTTP 雙協議入站與服務端轉發
- `pkg/router/` — 分流路由：內嵌 APNIC 中國大陸 IP 段、大陸域名表、直連 DNS 快取、自訂規則（`gen_cnip.py` 可重新產生資料表）
- `pkg/config/` — JSON 配置與 `veil22://` URI 編解碼（支援 `conns=` 並發參數）
- `pkg/platform/` — `TCP_NODELAY` 調優、Android DNS 回退解析與系統 CA 池載入
- `pkg/stats/`、`pkg/clientctl/` — 原子速率計數與本機回環 Bearer 認證 JSON 控制 API（`/status`、`/route`、`/rules`、`/connections`、`/logs`、`/check-ip`）
- `clients/macos/` — 原生 SwiftUI 選單列客戶端原始碼與 `build.sh`
- `clients/android/` — 原生 Android APK（Java + `VpnService` + `aapt2`/`d8`/`apksigner` `build.sh`）
- `dist/` — 已編譯與簽章的 `Veil22.app` 與 `veil22-android-arm64.apk`
- `internal/audit/` — USENIX'23、Aparecium、熵值、TLS-in-TLS、高延遲 BDP 與吞吐量實證審計套件
- `examples/` — [server.json](./examples/server.json)、[client.json](./examples/client.json)

## 已知邊界與部署建議

- **實驗性原創協議警告**：Veil22 尚未經過獨立第三方密碼學審計，也沒有長期真實 GFW 線上對抗測量；生產環境請審慎評估。
- **誘餌選擇**：務必選擇距離代理伺服器**近（RTT `< 5ms`）、支援 TLS 1.3 + HTTP/2、無跳轉**的目標站點，避免握手 RTT 與資料 RTT 落差過大。
- **IP/ASN 歸屬**：與 REALITY / ShadowTLS 一樣，若審查端對特定 IP 強制校驗 SNI 官方 ASN 歸屬，直連借用第三方域名仍會暴露；遇 IP 封鎖需配合中繼或更換 IP。
- **中繼場景**：若前置為內地雲主機（不想行任何 TLS 流量），可改用 `"mode": "direct-aead"`（僅限專線/IX，勿裸連 GFW）。
