# Address Lens

[![ci](https://github.com/Jest-Test-Team/address-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/Jest-Test-Team/address-lens/actions/workflows/ci.yml)

**English** | [中文說明](#中文說明)

Paste a crypto wallet address. Address Lens works out which chain it belongs to, checks it against
three screening sources at once, and shows their answers side by side, so you can see where they
agree, where they differ, and which one to look into further.

| Source | What it checks | Access |
|---|---|---|
| [GoPlus Security](https://gopluslabs.io/) | Malicious-address labels: phishing, theft, money laundering, sanctions, mixers, … | Free API, no key |
| [OFAC SDN list](https://sanctionssearch.ofac.treas.gov/) | Whether the address is on the U.S. Treasury's sanctions list. U.S. sanctions only | Official list, downloaded and matched on the server |
| [Chainabuse](https://www.chainabuse.com/) | Scams reported by the community (run by TRM Labs) | Key; about 10 calls a month on a standard key |

They disagree more than you might expect. The sanctioned TRON address in the examples is on the
OFAC list, but GoPlus has no record of it: looking at one source alone would have missed it.

**Why the official OFAC list rather than a sanctions API.** The free Chainalysis sanctions API's
documentation is now restricted to allow-listed IP addresses, and its sanctions data comes largely
from OFAC anyway. Matching the official list directly removes a dependency, needs no key or quota,
and keeps the looked-up address on the server. The Chainalysis client is still here: set
`CHAINALYSIS_API_KEY` and it is added as a fourth card.

Supported chains: TRON, EVM chains (Ethereum, BNB Smart Chain, Polygon, Arbitrum, Base, Optimism,
Avalanche), Bitcoin and Solana. Chain detection is
[onchain-qa](https://github.com/Jest-Test-Team/onchain-qa)'s `DetectChain`.

## Architecture

The browser only talks to the Go server. The server holds the API key, validates the address,
queries the sources and rates their answers; the page just draws the cards.

```mermaid
flowchart LR
    user(["Browser<br/>plain HTML / JS"])

    subgraph server["Go server · one Docker container on Render"]
        direction TB
        api["POST /api/lookup<br/>rate limit per IP · 4 KB body limit"]
        qa["onchain-qa (WASM)<br/>detect chain · validate address"]
        cache[("Cache<br/>answers only, not failures")]
        fan{{"Query every source at once<br/>each with its own timeout"}}
        rate["Rate and sort<br/>trust from benchmark.json<br/>do the sources agree?"]
        list[("OFAC SDN list<br/>in memory")]
    end

    goplus["GoPlus API"]
    abuse["Chainabuse API<br/>key stays on the server"]
    treasury["U.S. Treasury<br/>SDN.XML"]

    user -->|address| api --> qa
    qa -->|invalid: explain, query nothing| api
    qa -->|valid| cache --> fan
    fan --> goplus
    fan --> abuse
    fan -->|matched locally| list
    treasury -. "downloaded every 12 h" .-> list
    goplus & abuse & list --> rate
    rate -->|cards with something to say first| user

    bench["cmd/benchmark<br/>run by hand"] -. "known-bad and invalid addresses" .-> goplus
    bench -. "writes benchmark.json,<br/>embedded at build" .-> rate
```

The looked-up address goes to GoPlus and Chainabuse, never to the Treasury, and it is not logged.

## Rating the sources

An answer about an arbitrary address can't be graded: nobody knows the right answer. What can be
measured is **the source**, with inputs whose right answers are known. `cmd/benchmark` does that
for GoPlus, per chain, with [onchain-qa](https://github.com/Jest-Test-Team/onchain-qa):

- **Known bad**: addresses on the OFAC sanctions list. GoPlus has a "sanctioned" label, so on a
  chain it covers it should flag every one.
- **Invalid**: addresses that do not exist. On TRON they come from onchain-qa's generator (bad
  checksum, wrong prefix, truncated, lowercased, EVM format); on every chain, more are made by
  breaking known-bad addresses. onchain-qa confirms each is invalid before it is sent. A source
  should refuse them rather than answer as if they were real.

| Chain | Known bad flagged | Invalid refused | Rating |
|---|---|---|---|
| Ethereum | 30 / 30 | 0 / 9 | Medium |
| TRON | 0 / 29 | 0 / 12 | Low |
| Solana | 0 / 4 | 0 / 7 | Low |

<sub>Measured 2026-12-15 against the OFAC list of the same day; see
[`benchmark.json`](internal/provider/benchmark.json).</sub>

Two findings. GoPlus's data covers EVM chains, not TRON or Solana: there, its "no record" carries
almost no information, and the card says so. And it refused **none** of the 28 addresses that do
not exist: an Ethereum "address" with a `g` in it, or one digit too long, gets the same all-zero
answer as a real, clean address. That is the failure
[onchain-analytics-qa-kit](https://github.com/estateangela/onchain-analytics-qa-kit) found in a
KYT tool. Address Lens never sends an invalid address, so its own answers are not affected, but
the rating reflects it: high needs 90% of known-bad flagged **and** 90% of invalid refused.

Every card shows its rating and the evidence: GoPlus from the benchmark, OFAC as **official**
(it is the list itself), Chainabuse as **untested** (about 10 calls a month is too few to
benchmark). Rerun as the data changes; the service embeds the file, so committing a new run
updates every rating:

```bash
go run ./cmd/benchmark             # writes internal/provider/benchmark.json
```

Running it also found a bug: when rate-limited, GoPlus answers HTTP 200 with `code` 4029 rather
than HTTP 429, which the client had reported as a failure instead of a used-up quota.

## Comparing the sources

Each lookup also says whether the sources that answered agree. When one has a record and another
has none, a banner says so, notes that the sources check different things (so different results
are not necessarily a contradiction), and points out a "no record" from a source that covers the
chain poorly. It never says which source is right.

The cards are ordered by how much they say: a risk record first, then a "no record" from a source
that covers the chain, then one with a coverage caveat, then failures, and last the sources that
did not check at all.

## Design decisions

This is a lookup tool built by a QA engineer, so most of the work went into **not misleading the
person reading the result**.

- **There is no "safe".** A service that has nothing on an address answers `no_record`, shown as
  "no record: this does not mean safe". "We have no data" and "we checked and it is clean" are
  different answers. A test fails if the page ever says "safe".
- **Every card says what that source checks.** The OFAC list only covers U.S. sanctions, so its
  "no record" says nothing about scams. Three grey cards must not read as "three services checked
  everything".
- **Invalid addresses are never sent.** A typo is reported as a typo ("looks like a TRON address,
  but the checksum does not match") and no service is queried. An invalid address must not come
  back with a risk result: that is exactly the bug
  [onchain-analytics-qa-kit](https://github.com/estateangela/onchain-analytics-qa-kit) found in a
  real KYT tool.
- **Chain ambiguity is stated, not hidden.** An EVM address is the same on every EVM chain, so the
  page says which network it queried and lets you switch. Solana addresses and one-case EVM
  addresses have no checksum, and the page says so.
- **One failing service never hides the others.** Each is queried concurrently with its own
  timeout; a timeout, a rejected key or a used-up quota only affects that card.
- **Free quotas are protected.** Answers are cached (1 hour for GoPlus, 24 hours for Chainabuse),
  failures are not cached, Chainabuse stops calling for an hour after a rate-limit response, and
  each client gets 10 lookups a minute.
- **The sanctions list is never silently empty.** It is downloaded at start-up and every 12 hours;
  a failed or empty download keeps the list already loaded, and until the first download finishes
  the card says the list is loading rather than "no record". Matching is on the address itself,
  because the currency label on an entry does not name the chain ("USDT" entries are TRON,
  Ethereum and Bitcoin addresses), case-insensitive for EVM hex and bech32, exact for base58.
- **Every card links to the service's own website**, so you can go deeper with the one you trust,
  even when its API quota is used up.

## Privacy and security

- Looked-up addresses are sent to GoPlus and Chainabuse; the OFAC check runs on the server.
  Address Lens does not log addresses.
- API keys stay on the server. The page has a strict Content Security Policy (same-origin scripts
  and styles only, no framing), and every value from the API is written with `textContent`, never
  as HTML.
- The rate limiter keys on the **rightmost** `X-Forwarded-For` entry, the one the hosting edge
  adds. Earlier entries can be sent by the client itself.

## Run locally

```bash
go run ./cmd/address-lens            # http://localhost:8080
```

| Variable | Purpose |
|---|---|
| `CHAINABUSE_API_KEY` | Chainabuse API key (from your Chainabuse profile). Without it, the card links to the website |
| `CHAINALYSIS_API_KEY` | Optional. Adds a Chainalysis sanctions card |
| `OFAC_LIST_URL` | Optional. Where to download `SDN.XML` (default: the Treasury's Sanctions List Service) |
| `CLIENT_IP_HEADER` | Header the hosting edge sets to the client address, e.g. `X-Forwarded-For` on Render |
| `LOOKUPS_PER_MINUTE` | Lookups per client per minute (default 10) |
| `PORT` | Port to listen on (default 8080) |

A link like `/?address=0x…` runs that lookup when opened, so a result can be shared.

## Tests

```bash
go test -race ./...
```

The tests cover the behaviour above: invalid addresses never reach a service, "no record" always
says it is not a clean bill of health, a slow service times out without holding up the others,
failures are not cached, Chainabuse backs off after a rate limit, the OFAC list matches EVM and
bech32 addresses in any case but base58 exactly, a failed list refresh keeps the old list, the page
never says "safe", and the security headers are set. Services are replaced by local test servers;
the real APIs are never called in tests.

## Deploy

`render.yaml` is a [Render](https://render.com/) Blueprint for the Docker image. Set
`CHAINABUSE_API_KEY` in the Render dashboard. `/healthz` is the health check, and `/version` reports the deployed
commit, which [deploy-and-verify-action](https://github.com/estateangela/deploy-and-verify-action)
can wait for.

## Layout

```
cmd/address-lens      main: configuration, wiring, graceful shutdown
cmd/benchmark         rates GoPlus per chain with OFAC-listed and onchain-qa-generated inputs
internal/lookup       chain detection, concurrent queries, caching; the Status vocabulary
internal/provider     GoPlus, Chainalysis and Chainabuse clients
internal/server       HTTP API, rate limiting, security headers, the embedded page (web/)
```

## Disclaimer

Results come from third parties and are for reference only; they are not legal, compliance or
investment advice. Address Lens is not affiliated with GoPlus, Chainalysis, Chainabuse, TRM Labs or
the U.S. Treasury.

---

## 中文說明

[English](#address-lens) | **中文**

貼上一個錢包地址。Address Lens 會先判斷它是哪條鏈的地址，再**同時**查三個防詐與資安資料來源，
把結果並排顯示。這樣你可以看出它們哪裡一致、哪裡不同，再決定要深入使用哪一家。

| 資料來源 | 查什麼 | 取得方式 |
|---|---|---|
| [GoPlus Security](https://gopluslabs.io/) | 惡意地址標籤：釣魚、盜竊、洗錢、制裁、混幣器等 | 免費 API，不需要 key |
| [OFAC 制裁名單](https://sanctionssearch.ofac.treas.gov/) | 是否在美國財政部的制裁名單上。只含美國的制裁 | 官方名單，在伺服器下載後比對 |
| [Chainabuse](https://www.chainabuse.com/) | 社群回報的詐騙案件（由 TRM Labs 營運） | 需要 key；一般 key 一個月約 10 次 |

它們的答案不一致的情況比想像中多。首頁範例裡那個 TRON 地址在 OFAC 制裁名單上，GoPlus 卻沒有任何紀錄：
只看一家就會漏掉。

**為什麼直接用 OFAC 官方名單，而不用制裁 API？** Chainalysis 免費制裁 API 的文件現在只開放給白名單 IP，
而它的制裁資料本來就主要來自 OFAC。直接比對官方名單少一層依賴、不需要 key 和額度，地址也不會外傳。
Chainalysis 的串接程式碼仍然保留：設定 `CHAINALYSIS_API_KEY` 就會多出第四張卡片。

支援的鏈：TRON、EVM 鏈（以太坊、BNB Smart Chain、Polygon、Arbitrum、Base、Optimism、Avalanche）、
比特幣和 Solana。鏈種判斷使用 [onchain-qa](https://github.com/Jest-Test-Team/onchain-qa) 的 `DetectChain`。

### 架構

瀏覽器只跟 Go 後端溝通。API key、地址驗證、查詢各來源、評分都在後端，前端只負責把結果畫成卡片。

```mermaid
flowchart LR
    user(["瀏覽器<br/>純 HTML / JS"])

    subgraph server["Go 後端 · Render 上的一個 Docker 容器"]
        direction TB
        api["POST /api/lookup<br/>每個 IP 限流 · 請求上限 4 KB"]
        qa["onchain-qa（WASM）<br/>判斷鏈種 · 驗證地址"]
        cache[("快取<br/>只存成功的答案")]
        fan{{"同時查詢所有來源<br/>各自有逾時"}}
        rate["評分與排序<br/>可信度來自 benchmark.json<br/>來源是否一致"]
        list[("OFAC 制裁名單<br/>存在記憶體")]
    end

    goplus["GoPlus API"]
    abuse["Chainabuse API<br/>key 只在後端"]
    treasury["美國財政部<br/>SDN.XML"]

    user -->|地址| api --> qa
    qa -->|格式錯誤：說明原因，不送出查詢| api
    qa -->|格式正確| cache --> fan
    fan --> goplus
    fan --> abuse
    fan -->|在本機比對| list
    treasury -. "每 12 小時下載" .-> list
    goplus & abuse & list --> rate
    rate -->|有結果的卡片排前面| user

    bench["cmd/benchmark<br/>手動執行"] -. "已知風險與不存在的地址" .-> goplus
    bench -. "產生 benchmark.json，<br/>編譯時嵌入" .-> rate
```

查詢的地址會送到 GoPlus 和 Chainabuse，不會送到財政部，也不會寫進 log。

### 來源可信度

使用者隨便貼一個地址，沒有人知道正確答案，所以單次查詢的結果沒辦法評分。能評的是**來源本身**：用已知答案的輸入去測它。
`cmd/benchmark` 用 [onchain-qa](https://github.com/Jest-Test-Team/onchain-qa) 對 GoPlus 做這件事，每條鏈分開測：

- **已知有問題的地址**：OFAC 制裁名單上的地址。GoPlus 有「制裁名單」標籤，有涵蓋的鏈就應該全部標記。
- **不存在的地址**：TRON 的部分直接來自 onchain-qa 的產生器（檢查碼錯誤、前綴錯誤、截斷、轉小寫、EVM 格式）；
  每條鏈也會把制裁地址改壞來產生更多測試輸入。每一個都先經過 onchain-qa 確認無效才送出。來源應該拒絕它們，而不是當成真的地址回答。

| 鏈 | 已知有問題的地址：抓到 | 不存在的地址：拒絕 | 可信度 |
|---|---|---|---|
| 以太坊 | 30 / 30 | 0 / 9 | 中 |
| TRON | 0 / 29 | 0 / 12 | 低 |
| Solana | 0 / 4 | 0 / 7 | 低 |

<sub>2026-12-15 測量，使用同一天的 OFAC 名單；數據在 [`benchmark.json`](internal/provider/benchmark.json)。</sub>

兩個發現：GoPlus 的資料涵蓋 EVM 鏈，不涵蓋 TRON 和 Solana，在這兩條鏈上它的「沒有紀錄」幾乎沒有參考價值，卡片會直接說明。
另外，28 個不存在的地址它**一個都沒有拒絕**：含有 `g` 的以太坊「地址」、多一位數的地址，都得到和真實乾淨地址一樣的全 0 結果。
這正是 [onchain-analytics-qa-kit](https://github.com/estateangela/onchain-analytics-qa-kit) 在 KYT 工具上發現的問題。
Address Lens 不會送出無效地址，所以本站的查詢結果不受影響，但可信度評等會反映這件事：「高」需要已知有問題的地址抓到 90% 以上，
**而且**不存在的地址拒絕 90% 以上。

每張卡片都會顯示可信度和根據：GoPlus 依基準測試評等；OFAC 是「官方資料」（它就是名單本身）；Chainabuse 是「未測」
（一個月約 10 次額度不足以做基準測試）。資料更新後可以重跑，服務會內嵌結果檔，commit 新的結果，所有評等就會跟著更新：

```bash
go run ./cmd/benchmark             # 寫入 internal/provider/benchmark.json
```

跑測試時還順便抓到一個 bug：GoPlus 被限流時回傳的是 HTTP 200 加上 `code` 4029，而不是 HTTP 429，
原本的程式把它當成「查詢失敗」，而不是「額度用完」。

### 來源一致性與排序

每次查詢都會比較有回答的來源是否一致。一家有紀錄、另一家沒有時，會顯示提醒，並說明各來源查的範圍不同，結果不同不一定互相矛盾；
如果「沒有紀錄」的來源在這條鏈上覆蓋率很低，也會一併指出。它不會判斷哪一家才是對的。

卡片依「提供多少資訊」排序：有風險紀錄的在最前面，接著是可信來源的「沒有紀錄」，再來是附有覆蓋率警告的「沒有紀錄」，
然後是查詢失敗，最後是根本沒有查的來源。

### 設計決策

這是 QA 工程師做的查詢工具，所以大部分的心力都花在**不要誤導看結果的人**。

- **沒有「安全」這個結果。** 服務查不到資料時，回答是「沒有紀錄：不代表安全」。「沒有資料」和「查過了、沒問題」
  是兩種不同的答案。頁面只要出現「安全」，測試就會失敗。
- **每張卡片都寫清楚這家查了什麼。** OFAC 名單只含美國的制裁，它的「沒有紀錄」完全不代表沒有詐騙。
  三張灰色卡片不能被讀成「三家都檢查過、都沒問題」。
- **無效的地址不會送出查詢。** 打錯字會被當成打錯字回報（「看起來像 TRON 地址，但檢查碼對不上」），不會問任何一家。
  無效的地址不應該得到風險結果，這正是 [onchain-analytics-qa-kit](https://github.com/estateangela/onchain-analytics-qa-kit)
  在一個真實 KYT 工具裡發現的 bug。
- **鏈的不確定性要說出來。** EVM 地址在每條 EVM 鏈上都一樣，所以頁面會寫出查的是哪個網路，並讓你切換。
  Solana 地址和全大寫或全小寫的 EVM 地址沒有檢查碼，頁面也會提醒。
- **一家掛掉不會影響其他家。** 三家同時查詢、各自計時；逾時、key 被拒、額度用完，都只影響那一張卡片。
- **保護免費額度。** 結果會快取（GoPlus 1 小時、Chainabuse 24 小時），失敗的結果不快取；
  Chainabuse 被限流後一小時內不再呼叫；每個使用者每分鐘最多查 10 次。
- **制裁名單不會悄悄變成空的。** 名單在啟動時和每 12 小時下載一次；下載失敗或內容是空的，就保留原本的名單；
  第一次下載完成前，卡片顯示「載入中」而不是「沒有紀錄」。比對是看地址本身，因為名單上的幣種標籤不等於鏈
  （標成「USDT」的地址有 TRON、以太坊、比特幣三種）；EVM 和 bech32 地址不分大小寫，base58 地址必須完全一致。
- **每張卡片都附上該服務官網的連結。** 就算 API 額度用完，也能點過去，用你信任的那一家深入查詢。

### 隱私與安全

- 地址會送到 GoPlus 和 Chainabuse 查詢；OFAC 比對在伺服器上進行。Address Lens 不會記錄地址。
- API key 只存在伺服器上。頁面有嚴格的 Content Security Policy（只允許同源的 script 和 style，不允許被嵌入），
  API 回傳的資料一律用 `textContent` 寫入頁面，不會當成 HTML 執行。
- 限流依據的是 `X-Forwarded-For` **最右邊**的位址，也就是平台邊緣加上的那一個；前面的位址可能是使用者自己偽造的。

### 在本機執行

```bash
go run ./cmd/address-lens            # http://localhost:8080
```

環境變數請看上方英文版的表格。`/?address=0x…` 這種連結打開時會自動查詢，可以用來分享結果。

### 測試

```bash
go test -race ./...
```

測試涵蓋上面所有的設計決策。三家服務在測試中都用本機的測試伺服器取代，不會呼叫真正的 API。

### 免責聲明

結果來自第三方，僅供參考，不構成法律、法遵或投資建議。Address Lens 與 GoPlus、Chainalysis、Chainabuse、TRM Labs、美國財政部沒有任何關係。
