# Veil22 協議與 App：本機 A/B

基線 `72581b3`（v1.2.2），對比 v1.2.3 候選變更。Apple M2、darwin/arm64、Go 1.24.2。兩版使用同一份基準程式，各跑五次，取中位數。[逐次原始數據](local-bench-m2.tsv)。沒有使用個人節點、真實規則、系統代理或手機。

## 結果

| 實際量到的工作 | 基線 | 候選 | 解讀 |
|---|---:|---:|---|
| 分流：0 / 16 個關鍵字 | 79.86 / 157.3 ns | 81.63 / 161 ns | 小表無加速 |
| 分流：1,000 個關鍵字 | 5,725 ns | 87.56 ns | 65.4× |
| 分流：10,000 個關鍵字 | 55,970 ns | 88.08 ns | 635×，不是整條隧道的倍數 |
| 分流：以 581 個內建域名作不同長度的關鍵字 | 3,404 ns | 770 ns | 4.42× |
| 熱載入 10,000 個關鍵字 | 1.323 ms；1.805 MB 分配 | 1.694 ms；2.248 MB | 索引換來約 28% 載入時間開銷 |
| App：10,000 條規則，服務端產生狀態 JSON | 616.7 µs | 2.744 µs | 225×，不含 HTTP |
| 同一請求，經 localhost HTTP 讀完整 body | 847.7 µs | 39.88 µs | 21.3×，不含 UI 渲染 |
| 同一回應的 body | 490,721 B | 534 B | 減少 99.89% |
| App：沒有自訂規則，完整 HTTP 輪詢 | 39.53 µs | 39.56 µs | 基本不變 |
| 16,000 B 加密 record，收端確認完整交付 | 3 allocs/op；2,642 MB/s | 0 allocs/op；2,646 MB/s | 分配減少，速度近乎不變 |
| 64 KiB 加密 mux 批次，收端點算 bytes | 2,242 MB/s | 2,267 MB/s | 本機約 +1.1%，不視為可靠的外網增益 |

第一組分流測試是合成的前段命中、末段命中及未命中混合；581 詞組使用倉庫內的域名詞彙，但也不是使用者流量。輪詢基準使用合成的 DOMAIN-SUFFIX 規則。不能從這些數字推出 App 冷啟、畫面幀率、外網下載或 VPN 整體快了 100×。

## 行為與反例

- 新舊 App/API：原有 `/status` 仍回完整設定；兩端 App 使用 `/status?compact=1`，只省略 `rule_options`，日誌頁可加 `&logs=1`。`/connections?limit=30` 只格式化並傳最新的 30 筆，不改累計數；無參數仍回全部保留記錄。舊引擎忽略新參數，新 App 仍可讀取。
- Android 原取列算式在抽出畫面邏輯後實測：輸入 ID `[2,1]` 卻顯示 `[1,2]`。修正後 1,285 組 JVM 性質測試通過，包括空表、空列及超過顯示上限。
- 舊核心在鎖外編號，並行插入曾得到相鄰 ID `477,342`，不等於最新連續序列。新核心在寫入環形記錄時才編號。空長度的串流讀取現在也是 no-op，不等待、不消耗下一個 datagram。
- 五類歷史修正：同一批測試檔複製到原始 `34acb49`，五類都紅；候選版都綠。包括 mapped IPv4 的 wire 長度/往返、UDP 埠轉換、mapped CIDR 比對、拒絕後綴簡寫、IPv6 resolver 括號正規化。
- 三種 cipher × 兩種 framing × 兩個方向 × 七種 record 長度（含 rekey），共 84 條合法 fixture record。舊新 writer 的實際 wire bytes 雜湊相同，reader 逐條比對明文；golden 固定於 `TestKnownWireTranscript`。這不是對密碼協議的安全證明。

## 已證明的範圍

1. **關鍵字首條匹配。** 對非空字串 w，Contains(h,w) 等價於存在合法 offset，使 h 的該段長度 |w|、首 byte 與內容均等於 w。索引枚舉該首 byte 對應的所有可用長度，完整比較 substring；每個重複 w 只保留最早規則編號。對匹配編號和其他規則的候選編號取 min，等於線性掃描的首個結果。小表及非 DNS 長度輸入保留線性路徑。以未索引的線性 oracle 交叉 fuzz。
2. **最近記錄的有限狀態。** 容量 120 時，未滿狀態有 120 個（count=head），已滿有 120 個 head。用各不相同的 ID 代表任意記錄，實際 snapshot 對齊模型，覆蓋所有 240 個可達控制狀態 × 121 個長度，共 29,040 次前綴檢查，另驗 clear/refill。這是順序索引的有限狀態驗證，不是對所有執行緒交錯的證明。
3. **固定 IV 的 nonce 單射。** 就目前 `MakeNonce` 的實作，前 8 bytes 是 LE64(LE64(iv[:8]) XOR seq)，其餘 bytes 不變。如果固定 IV 下兩個輸出相等，把前 8 bytes 解成整數，再同時 XOR 同一 IV 低位，即得 seq1 = seq2。僅證明固定 IV 下不同 uint64 序號輸出不同；不保證所有呼叫者永不重用序號。

## 驗收與界限

- `go vet ./...` 通過；`go test -race -count=1 ./...` 通過 13 個有測試的套件、84 個頂層測試入口；platform 套件沒有測試。兩個獨立 fuzz run：規則 145,421 次、地址 435,478 次。
- 在隔離目錄實際建置 macOS App 及 Android APK，分別以 codesign / apksigner 驗簽。用 v1.2.2 與候選版實際 CLI 做舊舊、舊新、新舊、新新四種配對：每對經 SOCKS5、direct-aead + PQ 傳 3 × 8 MiB，全部 SHA-256 一致，並核對代理計數。每對另以正式 macOS App 資料型別解碼狀態與連線列表。沒有測 Android 真機 UI 或外網。
- 產品 Go/Java/Swift 實體行數（不含測試）19,783 → 19,776，**淨減 7 行，不是減半**。合併重複的讀寫等待、開流錯誤處理、UDP endpoint 檢查、Android 色盤及分流入口。連所有 Go/Java/Swift/Python/shell 測試與工具計算，25,328 → 26,070 行。沒有刪功能、測試或其中一個平台來湊行數。
- 本地 Git 歷史只有五個發布型 commit；沒有逐 bug 對應表。本次沒有將所有歷史修正逐一做舊版反證，亦未形式化整個協議。以上數據於 v1.2.3 打包發布前測得。

## 重跑

在原版 archive 與候選樹之間複製同一份 `pkg/{router/keyword_bench_test,clientctl/poll_test,transport/bench_test,mux/bench_test}.go`。在兩棵樹分別執行（bash/zsh）：

```sh
go test -p 1 ./pkg/{router,clientctl,transport,mux} -run '^$' \
  -bench '^Benchmark(AppKeywordRouting|KeywordDomainCorpus|AppStatusPoll|RecordConn16K_TLS13|MuxThroughput64K_AES256_Jitter|RecordEvent)$' \
  -benchmem -benchtime=200ms -count=5
```

JDK 17：以 javac --release 11 將 `clients/android/src/com/veil22/client/ConnectionPreview.java` 與 `clients/android/test/com/veil22/client/ConnectionPreviewTest.java` 編到臨時 class 目錄，再跑 `java -cp "$classes" com.veil22.client.ConnectionPreviewTest`。

混版 smoke 可獨立跑：`python3 tests/local_compat.py "$old_engine" "$new_engine"`。要驗 macOS 正式 decoder，先以 `swiftc -O -parse-as-library clients/macos/ThemeAndModels.swift tests/DecodePoll.swift -o "$decoder"` 編譯，再將 `"$decoder"` 加到 smoke 指令尾。測試只開 loopback、使用即棄設定並清理子行程。
