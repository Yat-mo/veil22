# Veil22 Protocol Specification (v1.0-draft)

> **定位**：參考 **Shadowsocks 2022 (SIP022 / SIP023)** 的精簡密碼核心與工程哲學，並吸收 **XTLS/REALITY**、**ShadowTLS v3**、**AnyTLS**、**XTLS-Vision** 及 **GFW 實證研究（USENIX Security '23 / '25、Aparecium 2025）** 經驗而設計的新一代抗封鎖代理協議。

---

## 1. 設計動機與借鑒來源

| 參考協議 / 研究 | 借鑒的核心思想 | 解決的既有弱點 |
| :--- | :--- | :--- |
| **Shadowsocks 2022** (`SIP022` / `SIP023`) | 固定長度高熵 PSK（禁用 `EVP_BytesToKey`）、`BLAKE3` 域分離 KDF、現代 AEAD、`SOCKS5` 緊湊地址格式、±30s 時間窗 + 60s 精確抗重放表（禁用會誤報的 Bloom Filter）、單埠多用戶身份識別、單次讀取防位元組預言機 | 裸 SS-2022 缺乏前向保密、首包高熵不滿足 USENIX'23 Ex1–Ex5 豁免、無真實網站回落、1:1 TCP 連線映射易洩露握手關聯 |
| **XTLS / REALITY** | 免域名免憑證借用真實 TLS 1.3 站點、`uTLS` 瀏覽器 `ClientHello` 指紋、`KeyShare` X25519 臨時公鑰 + `SessionID` 32B AEAD 認證（綁定完整 `ClientHello` 為 AAD）、失敗透明 TCP 拼接回落 | REALITY 需 fork 整個 Go `crypto/tls` 並偽造 `ServerHello`/憑證、主動探測並手動填充 `EncryptedExtensions` / `Certificate` / `Finished` / `NewSessionTicket` 長度 |
| **ShadowTLS v3** | 直接透傳真實誘餌伺服器的完整 TLS 1.3 握手，無需修改 TLS 庫 | **修復 Aparecium (2025.05) 兩大致命缺陷**：① 徹底移除 ShadowTLS v3 的 4B HMAC「染色」（避免 `ServerFinished` 從 53/69B 膨脹到 57/73B）；② 完整原樣透傳誘餌站點的握手後 `NewSessionTicket` 記錄 |
| **AnyTLS** | 輕量 7B 幀頭多路復用、LIFO 空閒會話池（打破外層與內層握手 1:1 關聯）、可由伺服器動態下發的聲明式分包／填充策略 (`paddingScheme`) | 補上單流信用窗口流控 (`cmdWindow`) 防止慢流隊頭阻塞、TCP 半關閉 (`cmdFIN`)、原生 `UDP-over-TCP` 幀、**雙向**首包整形，以及無需重連的對稱金鑰棘輪 (`cmdRekey`) |
| **XTLS-Vision** | 偵測內層 TLS 握手首包 (`0x16 0x03 0x01..0x03`) 並僅對握手期整形，進入大流量 `ApplicationData` 後停止額外填充以保留吞吐 | 同時兼顧非 TLS 內層協議（SSH/DNS/HTTP）與低頻寬開銷 |
| **USENIX Security '25 QUIC 審查研究** | GFW 自 2024 年 4 月起解密 QUIC Initial 首包審查 SNI，且國內寬頻常對跨境 UDP 限速/丟包 | 主傳輸層堅持 **TCP + 真 TLS 1.3 偽裝**，將 UDP 封裝於復用會話內 (`UDP-over-TCP`)，同時避開出口 UDP NAT 60s 逾時 |

---

## 2. 威脅模型與安全目標（含誠實邊界）

### 2.1 防禦目標
1. **被動 DPI 與全加密流量檢測（USENIX Security '23）**：外層握手為 100% 真實瀏覽器指紋 (`uTLS`) 與真實誘餌站點產生的合法 TLS 1.3 流量，所有資料幀均為合法 RFC 8446 `0x17 03 03` `ApplicationData` 記錄（密文長度 `≤ 16400B`）。
2. **Aparecium 類握手長度與 `NewSessionTicket` 差異檢測（2025）**：
   - `ServerHello`、`ChangeCipherSpec`、`EncryptedExtensions`、`Certificate`、`CertificateVerify`、`Finished` 長度與記錄邊界 **0 位元組增減**。
   - `ClientFinished` 原樣送達誘餌伺服器，誘餌伺服器回傳的真實 `NewSessionTicket`（無論 0、1 或 2 條）在切換前 **原樣透傳** 給客戶端。
3. **主動探測與重放攻擊**：
   - 任何未授權、非 TLS、錯誤 SNI、超時（`|now - ts| > 30s`）、重放（60s 精確表命中）、篡改的連線，均 **零預言機透明拼接 (TCP splice)** 至真實誘餌 HTTPS 站點。
   - 僅在 `ClientHello.SessionID` AEAD 驗證成功後才寫入重放表，避免垃圾連線洪泛撐爆伺服器記憶體。
4. **主動中間人流量劫持（ShadowTLS #30 攻擊）**：
   - 若審查者把客戶端 `ClientHello` 直接轉發給真實誘餌站點，伺服器端**零額外位元組的 `ServerRandom` XOR 證明**（見 §3.3）會立即讓客戶端察覺；客戶端不發送任何代理密文、不觸發 `bad_record_mac`，而是正常完成誘餌站點 TLS 握手、送出良性 HTTP 掩護請求並以標準 `close_notify` 關閉。
5. **前向保密與後量子防護 (HNDL)**：
   - 握手切換階段執行獨立臨時 **X25519 + ML-KEM-768** 混合金鑰交換，並與 `PSK` 混合；即使日後伺服器靜態私鑰 `S_priv` 與 `PSK` 同時洩漏，歷史截獲流量仍不可解密。
   - 長連線內建 `cmdRekey` 單向棘輪，達到位元組/記錄閾值自動輪換流量金鑰。
6. **TLS-in-TLS 流量指紋緩解**：
   - 多路復用 + LIFO 空閒會話池 + 雙向動態分片/填充 + 內層 TLS 握手包感知拆分 + 伺服器熱更新填充方案。

### 2.2 誠實邊界（本協議**無法**魔法解決的問題）
- **IP / ASN 與 SNI 歸屬不一致**：與 REALITY、ShadowTLS 相同，若審查者建立嚴格的「目的 IP 必須屬於 SNI 官方 ASN」白名單，借用第三方域名的直連 IP 仍具風險。建議挑選與伺服器同區域、低延遲（`< 5ms`）、支援 TLS 1.3 + H2 且不強制跳轉的誘餌站點。
- **握手 RTT 與代理 RTT 差值**：誘餌站點若離代理伺服器太遠，握手期延遲會明顯大於後續資料期延遲；實務部署時誘餌站點應就近選擇。
- **端到端封鎖整個 IP 或機房段**：若審查者直接黑洞伺服器 IP，任何直連協議皆無法繞過，需搭配中繼/CDN 或更換 IP。
- **自適應機器學習流量分析**：動態填充與復用可顯著提高誤報成本與分類難度，但無法從數學上證明對未來未知統計分類器永久不可區分。

---

## 3. 傳輸模式一：`phantom-tls`（預設，中國大陸直連抗封鎖）

### 3.1 密碼原語與金鑰材料
- **KDF**：`BLAKE3::derive_key(context, key_material)`，所有子金鑰均具唯一 ASCII domain-separation `context`。
- **AEAD 套件**（`cipherID`）：
  - `0x01`: `AES-128-GCM`（16B key, 12B nonce, 16B tag）
  - `0x02`: `AES-256-GCM`（32B key, 12B nonce, 16B tag）— 預設
  - `0x03`: `ChaCha20-Poly1305`（32B key, 12B nonce, 16B tag）
- **伺服器靜態金鑰**：
  - `S_priv` / `S_pub`：X25519 靜態金鑰對（各 32B）。
  - `iPSK`：入口群組預共享金鑰（32B 隨機位元組，base64 編碼）。
  - 用戶表：每名用戶擁有獨立 `uPSK`（32B），`userID = BLAKE3::derive_key("veil22-v1-uid", uPSK)[0:6]`（單用戶模式預設 `uPSK = iPSK`）。

### 3.2 Phase 1a：`ClientHello` 隱蔽認證（32B `legacy_session_id`）
客戶端使用 `uTLS` 建構真實瀏覽器 TLS 1.3 `ClientHello`（支援 `chrome`、`firefox`、`safari`、`ios`、`edge`、`randomized`、`golang`）：

1. 依確定性順序提取客戶端臨時 X25519 公鑰 `C_pub`（32B）及對應私鑰 `C_priv`：
   - 優先取獨立 `key_share` 群組 `X25519 (0x001d)`（32B）；
   - 若無，則取混合後量子群組 `X25519MLKEM768 (0x11ec)` 的後 32 位元組 `data[1184:1216]`。
2. 計算認證金鑰：
   ```text
   ecdh_ss  = X25519(C_priv, S_pub)   // 拒絕 RFC 7748 全零低階點
   auth_key = BLAKE3::derive_key("veil22-v1-clienthello-auth",
                                 ecdh_ss || iPSK || ClientRandom[0:20])  // 32B
   ```
3. 構造 16 位元組明文 `pt`：
   ```text
   +--------+-------+--------+------------------+-------+
   | ver 1B | flg 1 | uid 6B | unix_sec u48be   | rnd 2 |
   +--------+-------+--------+------------------+-------+
     0x01     0x00   userID   6B 秒級時間戳       隨機
   ```
4. 將 `ClientHello` 握手訊息（不含 5B TLS record header）中的 `SessionID[0:32]` 暫時清零，記為 `ch_zeroed`。
5. 以 `AES-256-GCM` 加密：
   ```text
   SessionID = AES-256-GCM.Seal(key = auth_key,
                                nonce = ClientRandom[20:32],
                                plaintext = pt,
                                aad = ch_zeroed)   // 16B CT + 16B tag = 32B
   ```
6. 將 32B `SessionID` 寫回 `ClientHello`，並計算 `ch_hash = BLAKE3(ch_with_sessionid)`（32B）。

**伺服器端驗證流程**：
- 首個位元組若非 `0x16` 或版本非 `0x03 0x00..0x03`，立即撥號 `decoy` 並透明拼接，不等待額外位元組。
- 完整讀取首個 TLS record（上限 `16384B`，容許跨 TCP segment 分片以相容 `X25519MLKEM768` ~1750B `ClientHello`）。
- 嚴格檢查：`ClientHello (0x01)`、`supported_versions` 含 `0x0304`、`SNI` 在白名單、`len(SessionID) == 32`、能提取 `C_pub`。
- 解密 `SessionID` 並驗證 `ver == 0x01`、`flags == 0x00`、`|now - unix_sec| ≤ maxTimeDiff`（預設 `30s`）、`userID` 存在。
- 檢查 60 秒精確抗重放表 `CheckAndInsert(SessionID)`（**僅於 AEAD 通過後插入**）。
- **任一步驟失敗 → 立即將已讀取原始位元組及後續雙向流量原樣 TCP splice 至 `decoy`**。

### 3.3 Phase 1b：零額外位元組 `ServerRandom` XOR 伺服器證明（核心創新）
認證成功後，伺服器仍將**完全未修改的 `ClientHello`** 轉發給真實 `decoy` 站點：

1. 讀取 `decoy` 回傳的首個 `ServerHello` 記錄，檢查：
   - 必須含 `supported_versions == 0x0304`（TLS 1.3）；
   - `ServerRandom` 不得等於 `HelloRetryRequest` 魔數 (`CF 21 AD 74 ... 33 9C`)。
   - 若不符合，不修改任何位元組，直接退回純 TCP splice。
2. 計算一次性遮罩：
   ```text
   mask = BLAKE3::derive_key("veil22-v1-server-random-mask",
                             auth_key || ch_hash)   // 32B
   R_wire = R_orig XOR mask
   ```
   （若 `R_wire` 偶發撞中 `HRR` 魔數或 RFC 8446 降級哨兵 `DOWNGRD`，同樣退回純 TCP splice。）
3. 僅原地覆寫 `ServerHello.Random`（32B → 32B，**總長度 0 變化**），並與同批抵達的 `CCS`、`EncryptedExtensions`、`Certificate`、`CertificateVerify`、`Finished` **原樣合併寫回客戶端**。
4. **客戶端雙候選驗證**（不需 fork TLS 庫）：
   - `veilReadWriter` 在將 `ServerHello` 交給 `uTLS` 前，先完整讀入 `ServerHello` 及首個 `0x17 03 03` 加密握手記錄（`EncryptedExtensions`），其間保留任何 `CCS`。
   - 客戶端用 `R_cand = R_wire XOR mask` 重算 RFC 8446 §7.1 的 `server_handshake_traffic_secret` / `s_hs_key` / `s_hs_iv`，嘗試 AEAD 解開首個 `0x17 03 03` 記錄：
     - **成功（誤報率 `2^-128`）**：伺服器身份已密碼學確認！將佇列中 `ServerHello.Random` 還原為 `R_orig` 後交給 `uTLS`，由 `uTLS` 完成真實憑證鏈驗證並送出合法 `CCS + ClientFinished`。
     - **失敗**：保持 `R_wire` 原樣交給 `uTLS`：
       - 若 `uTLS.Handshake()` 成功 → 連線已被 MITM 導向真實誘餌站點（或伺服器因時鐘偏差/重放拒絕）；客戶端送出良性 HTTP 掩護請求（`GET <spiderPath>`），讀回部分回應並以標準 `close_notify` 優雅關閉，絕不發送代理密文。
       - 若 `uTLS.Handshake()` 失敗 → 封包遭篡改，`uTLS` 依標準 TLS 1.3 送出 `bad_record_mac` alert。

> **為何優於 ShadowTLS v3？** ShadowTLS v3 在每個 `decoy → client` 握手 `0x17` 記錄前加 4B HMAC，導致 `ServerFinished` 從標準 53/69B 變為 57/73B，被 Aparecium 直接秒殺。Veil22 的 `ServerRandom` XOR **不增加任何 1 位元組**，且 `EncryptedExtensions` 到 `Finished` 及後續 `NewSessionTicket` 全程一字不改。

### 3.4 Phase 1c：握手後 `NewSessionTicket` 真實透傳與 Phase 2 後量子切換
1. 客戶端 `uTLS` 完成握手並送出 `CCS + ClientFinished`（伺服器原樣轉發至 `decoy`）。
2. 客戶端脫離 `uTLS`（不呼叫 `uConn.Close()`，避免發送 `close_notify`），構造 `ClientSwitch`：
   ```text
   init_c2s_key = BLAKE3::derive_key("veil22-v1-init-c2s", auth_key || R_orig || ch_hash)

   ClientSwitch 明文:
   +--------+----------+-------+--------------+-------------+---------+-----------+---------------+---------+---------+
   | ver 1B | cipher 1 | flg 1 | userProof 16 | c_eph_pub32 | ekLen 2 | mlkemEK   | padDigest 16B | padLen2 | padding |
   +--------+----------+-------+--------------+-------------+---------+-----------+---------------+---------+---------+
   ```
   - `userProof = BLAKE3::derive_key("veil22-v1-user-proof", uPSK || auth_key || R_orig)[0:16]`
   - 若啟用後量子（`flg & 0x01 == 1`，預設開啟），`mlkemEK` 為 Go 1.24 標準庫生成的臨時 `ML-KEM-768` 封裝金鑰（`1184B`）。
   - 以 `AES-256-GCM(init_c2s_key, nonce=0, pt, aad=hdr5)` 封裝成單一標準 `0x17 03 03 <u16 len>` TLS 記錄（總長依 `paddingScheme[0]` 隨機化）。
3. 伺服器持續將 `client → decoy` 的非切換 `0x17` 記錄（含 `ClientFinished`）原樣轉發（最多嘗驗 4 條 `0x17` 記錄，超過即永久轉為純 TCP splice 防 DoS）。當某條 `0x17` 記錄成功通過 `init_c2s_key` AEAD 解密且 `userProof` 常數時間比對通過：
   - **等待 `nstGrace` 寬限窗**（預設 `120ms`，收到首條真實 `NewSessionTicket` 後縮短為 `25ms` 以便收齊 OpenSSL 的第 2 條 NST，上限 `250ms`），期間在 `writeMu` 記錄邊界鎖保護下繼續將 `decoy` 產生的真實 `NewSessionTicket` 原樣透傳給客戶端。
   - 在完整 TLS 記錄邊界原子停止 `decoy → client` 轉發並靜默關閉 `decoy` 連線。
   - 產生臨時 `X25519` `(s_eph_priv, s_eph_pub)` 及（若啟用 PQ）`ML-KEM-768.Encapsulate(mlkemEK) → (pq_ss 32B, pq_ct 1088B)`。
   - 若客戶端 `padDigest` 與伺服器不同，於 `ServerSwitch` 附帶最新 `paddingScheme`。
   - 以 `init_s2c_key = BLAKE3::derive_key("veil22-v1-init-s2c", auth_key || R_orig || ch_hash || BLAKE3(clientSwitchPlain))` 封裝 `ServerSwitch` 為標準 `0x17 03 03` 記錄回傳。
4. 客戶端於等待 `ServerSwitch` 期間收到每條 `0x17 03 03` 記錄：
   - 先嘗試 `init_s2c_key` 解密 → 成功即完成切換。
   - 若失敗 → 以從記憶體 `KeyLogWriter` 擷取的真實 `SERVER_TRAFFIC_SECRET_0` 驗證是否為 `decoy` 合法的 `NewSessionTicket`（TLS 1.3 內層 content type `0x16`，最多允許 8 條）→ 合法則靜默吸收並繼續等 `ServerSwitch`；兩者皆失敗則視為篡改，送出標準 24B 加密 TLS Alert 並關閉。
5. **最終會話金鑰派生（前向保密 + 後量子混合）**：
   ```text
   ikm    = X25519(c_eph, s_eph) || pq_ss || ecdh_ss || uPSK || R_orig || ch_hash
   master = BLAKE3::derive_key("veil22-v1-master", ikm)
   k_c2s  = BLAKE3::derive_key("veil22-v1-traffic-c2s", master)[0:keyLen]
   k_s2c  = BLAKE3::derive_key("veil22-v1-traffic-s2c", master)[0:keyLen]
   iv_c2s = BLAKE3::derive_key("veil22-v1-iv-c2s", master)[0:12]
   iv_s2c = BLAKE3::derive_key("veil22-v1-iv-s2c", master)[0:12]
   ```
   派生完成後立即以零覆寫 `c_eph_priv`、`s_eph_priv`、`pq_ss`、`ikm`、`master`。

### 3.5 Phase 3：TLS 記錄層與關閉語義
- 每條資料記錄：
  ```text
  +------+------+------+--------+------------------------------+
  | 0x17 | 0x03 | 0x03 | len u16| AEAD(key, iv^seq, pt, hdr5)  |
  +------+------+------+--------+------------------------------+
  ```
  - `len = len(pt) + 16 ≤ 16400`（嚴格遵守 RFC 8446 §5.2 上限，`len(pt) ≤ 16384`）。
  - `nonce = iv XOR u96le(seq)`，`seq` 由 0 嚴格遞增。
  - `AAD = hdr5`（防止記錄長度竄改、剪切拼接、重排與跨記錄重放）。
- **解密失敗或優雅關閉**：寫出固定 **24 位元組** 的 `0x17 03 03 00 13 <19B random>`（與 RFC 8446 加密 TLS 1.3 2B Alert + 1B `0x15` + 16B tag 總長 `5+19=24B` 完全一致），隨後執行 `CloseWrite()` 並排空殘餘輸入再 `Close()`。

---

## 4. 傳輸模式二：`direct-aead`（專線 / IX / 內網中繼可選）

針對**不想攜帶 TLS SNI** 的內地中繼前置（如阿里雲/騰訊雲 → CNIX/IEPL 專線）場景，提供共用的無 TLS 記錄模式：
- 保留完整 `X25519 (+ ML-KEM-768) + iPSK/uPSK + BLAKE3 + AEAD` 前向保密、±30s 時間窗與 60s 精確抗重放表。
- 認證失敗時採用 **Shadowsocks 2022 §3.1.4 統一關閉策略**（`shutdown(SHUT_WR)` + 限額排空至 EOF，或 `SO_LINGER(0)` 統一 RST），杜絕 1-byte 位元組消耗預言機。
- **注意**：`direct-aead` 不具備真實網站偽裝，**不建議直接裸連穿越 GFW**；直連 GFW 請一律使用預設 `phantom-tls` 模式。

---

## 5. 多路復用會話層與抗 TLS-in-TLS 整形

### 5.1 幀格式（7B 固定頭）
```text
+--------+--------------+------------+------------------+
| cmd 1B | streamID u32 | length u16 | payload (len B)  |
+--------+--------------+------------+------------------+
```

| `cmd` | 名稱 | 方向 | 說明 |
| :---: | :--- | :---: | :--- |
| `0x00` | `cmdPad` | 雙向 | 隨機/全零填充資料，接收端直接丟棄 |
| `0x01` | `cmdSYN` | C→S | 開啟流：`proto(1B: 1=TCP, 2=UDP) \|\| SOCKS5_ADDR \|\| optional_early_data` |
| `0x02` | `cmdSYNACK` | S→C | 建連回報：空 payload = 成功；非空 = UTF-8 錯誤原因 |
| `0x03` | `cmdPSH` | 雙向 | TCP 串流資料；UDP 流則為 `SOCKS5_ADDR \|\| datagram` |
| `0x04` | `cmdFIN` | 雙向 | 優雅半關閉（僅關閉寫方向，支援 HTTP/1.0 / SSH 半關閉） |
| `0x05` | `cmdRST` | 雙向 | 強制中止流 |
| `0x06` | `cmdWindow` | 雙向 | 信用流控：`u32be deltaBytes`（預設每流初始窗口 `512 KiB`，消費達 `256 KiB` 補發） |
| `0x07` | `cmdPing` | 雙向 | 保活心跳（8B 不透明 token） |
| `0x08` | `cmdPong` | 雙向 | 心跳回應（原樣回傳 8B token） |
| `0x09` | `cmdRekey` | 單向觸發 | 發送端送出此幀後，該方向立即以 `BLAKE3::derive_key("veil22-v1-rekey", oldKey \|\| u64be(seq))` 輪換金鑰並重置 `seq=0`（預設每 `1 GiB` 或 `2^20` 條記錄觸發） |
| `0x0A` | `cmdConfig` | S→C | 伺服器動態下發新 `paddingScheme` 供後續新建會話使用 |
| `0x0B` | `cmdClose` | 雙向 | 優雅關閉整條會話 |

### 5.2 雙向動態分片／填充策略 (`paddingScheme`)
語法相容並擴展 AnyTLS：
```text
stop=8
0=120-380
1=140-460
2=320-520,c,420-960,c,420-960,c,420-960
3=160-420,c,520-1180
4=480-1120
5=480-1280
6=600-1360
7=600-1400
```
- **客戶端與伺服器雙向生效**：`pkt 0` 用於 `ClientSwitch` / `ServerSwitch` 隨機填充；`pkt 1..stop-1` 依區間拆分實際記錄或插入 `cmdPad`；遇到 `c` 檢查點且無剩餘有效負載時提早停止，避免浪費流量。
- **內層 TLS 握手感知（Vision 啟發）**：即使會話已超過 `stop=8`（例如復用的長連線新開一條 HTTPS 流），若某條新流的首個 `cmdPSH` 以 `0x16 0x03 0x01..0x03` 開頭（內層 TLS `ClientHello` / `ServerHello`），自動將其拆成 2–3 段隨機長度並附加 `64–384B` 隨機 `cmdPad`，避免 517B 內層 `ClientHello` 直接 1:1 映射到單一外層記錄；該流進入大流量後即刻停止填充。
- **大包上限抖動（可選）**：大量傳輸時可將單條外層 `0x17 03 03` 記錄明文上限在 `[11264, 16384]` 之間輕微隨機化，避免連續恆定 `16400B` 鋸齒特徵。

### 5.3 LIFO 空閒會話池
- 多條內層 TCP/UDP 流可共享同一條外層會話（`maxStreamsPerSession`，預設 `32`），閒置後放回會話池。
- 優先選取 `Seq` 最大的最新活躍/空閒會話；定期淘汰超過 `idleTimeout`（預設 `90s`）的最老空閒會話，同時維持 `minIdleSessions`（預設 `1`）條預熱會話以實現使用者端 **0-RTT 建連體感**。

---

## 6. 分享連結格式 (`veil22://`)

```text
veil22://<base64url(userPSK)>@<host>:<port>?mode=phantom-tls&ipsk=<base64url(iPSK)>&pub=<base64url(S_pub)>&sni=<decoy_sni>&fp=chrome&cipher=aes-256-gcm&pq=1#remark
```
（單用戶模式下 `ipsk` 可省略，預設等同 `userPSK`。）
