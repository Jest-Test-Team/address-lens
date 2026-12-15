# Address Lens

[![ci](https://github.com/Jest-Test-Team/address-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/Jest-Test-Team/address-lens/actions/workflows/ci.yml)

**English** | [中文說明](#中文說明)

Paste a crypto wallet address. Address Lens works out which chain it belongs to, asks three
screening services about it at once, and shows their answers side by side, so you can see where
they agree, where they differ, and which one to look into further.

| Service | What it checks | Access |
|---|---|---|
| [GoPlus Security](https://gopluslabs.io/) | Malicious-address labels: phishing, theft, money laundering, sanctions, mixers, … | Free, no key |
| [Chainalysis](https://www.chainalysis.com/) | Whether the address is on a sanctions list (OFAC, UN, EU, …). Sanctions only | Free key |
| [Chainabuse](https://www.chainabuse.com/) | Scams reported by the community (run by TRM Labs) | Key; about 10 calls a month on a standard key |

Supported chains: TRON, EVM chains (Ethereum, BNB Smart Chain, Polygon, Arbitrum, Base, Optimism,
Avalanche), Bitcoin and Solana. Chain detection is
[onchain-qa](https://github.com/Jest-Test-Team/onchain-qa)'s `DetectChain`.

## Design decisions

This is a lookup tool built by a QA engineer, so most of the work went into **not misleading the
person reading the result**.

- **There is no "safe".** A service that has nothing on an address answers `no_record`, shown as
  "no record: this does not mean safe". "We have no data" and "we checked and it is clean" are
  different answers. A test fails if the page ever says "safe".
- **Every card says what that service checks.** Chainalysis only checks sanctions, so its "no
  record" says nothing about scams. Three grey cards must not read as "three services checked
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
- **Free quotas are protected.** Answers are cached (1 hour for GoPlus, 6 hours for Chainalysis,
  24 hours for Chainabuse), failures are not cached, Chainabuse stops calling for an hour after a
  rate-limit response, and each client gets 10 lookups a minute.
- **Every card links to the service's own website**, so you can go deeper with the one you trust,
  even when its API quota is used up.

## Privacy and security

- Looked-up addresses are sent to the three services and are not logged by Address Lens.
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
| `CHAINALYSIS_API_KEY` | [Free sanctions API key](https://public.chainalysis.com/docs/index.html). Without it, the card says "not configured" |
| `CHAINABUSE_API_KEY` | Chainabuse API key (from your Chainabuse profile). Without it, the card links to the website |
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
failures are not cached, Chainabuse backs off after a rate limit, the page never says "safe", and
the security headers are set. Services are replaced by local test servers; the real APIs are
never called in tests.

## Deploy

`render.yaml` is a [Render](https://render.com/) Blueprint for the Docker image. Set the two API
keys in the Render dashboard. `/healthz` is the health check, and `/version` reports the deployed
commit, which [deploy-and-verify-action](https://github.com/estateangela/deploy-and-verify-action)
can wait for.

## Layout

```
cmd/address-lens      main: configuration, wiring, graceful shutdown
internal/lookup       chain detection, concurrent queries, caching; the Status vocabulary
internal/provider     GoPlus, Chainalysis and Chainabuse clients
internal/server       HTTP API, rate limiting, security headers, the embedded page (web/)
```

## Disclaimer

Results come from third parties and are for reference only; they are not legal, compliance or
investment advice. Address Lens is not affiliated with GoPlus, Chainalysis, Chainabuse or TRM Labs.

---

## 中文說明

[English](#address-lens) | **中文**

貼上一個錢包地址。Address Lens 會先判斷它是哪條鏈的地址，再**同時**詢問三家防詐與資安服務，
把它們的回答並排顯示。這樣你可以看出三家哪裡一致、哪裡不同，再決定要深入使用哪一家。

| 服務 | 查什麼 | 取得方式 |
|---|---|---|
| [GoPlus Security](https://gopluslabs.io/) | 惡意地址標籤：釣魚、盜竊、洗錢、制裁、混幣器等 | 免費，不需要 key |
| [Chainalysis](https://www.chainalysis.com/) | 是否在制裁名單上（美國 OFAC、聯合國、歐盟等）。只查制裁 | 免費申請 key |
| [Chainabuse](https://www.chainabuse.com/) | 社群回報的詐騙案件（由 TRM Labs 營運） | 需要 key；一般 key 一個月約 10 次 |

支援的鏈：TRON、EVM 鏈（以太坊、BNB Smart Chain、Polygon、Arbitrum、Base、Optimism、Avalanche）、
比特幣和 Solana。鏈種判斷使用 [onchain-qa](https://github.com/Jest-Test-Team/onchain-qa) 的 `DetectChain`。

### 設計決策

這是 QA 工程師做的查詢工具，所以大部分的心力都花在**不要誤導看結果的人**。

- **沒有「安全」這個結果。** 服務查不到資料時，回答是「沒有紀錄：不代表安全」。「沒有資料」和「查過了、沒問題」
  是兩種不同的答案。頁面只要出現「安全」，測試就會失敗。
- **每張卡片都寫清楚這家查了什麼。** Chainalysis 只查制裁，它的「沒有紀錄」完全不代表沒有詐騙。
  三張灰色卡片不能被讀成「三家都檢查過、都沒問題」。
- **無效的地址不會送出查詢。** 打錯字會被當成打錯字回報（「看起來像 TRON 地址，但檢查碼對不上」），不會問任何一家。
  無效的地址不應該得到風險結果，這正是 [onchain-analytics-qa-kit](https://github.com/estateangela/onchain-analytics-qa-kit)
  在一個真實 KYT 工具裡發現的 bug。
- **鏈的不確定性要說出來。** EVM 地址在每條 EVM 鏈上都一樣，所以頁面會寫出查的是哪個網路，並讓你切換。
  Solana 地址和全大寫或全小寫的 EVM 地址沒有檢查碼，頁面也會提醒。
- **一家掛掉不會影響其他家。** 三家同時查詢、各自計時；逾時、key 被拒、額度用完，都只影響那一張卡片。
- **保護免費額度。** 結果會快取（GoPlus 1 小時、Chainalysis 6 小時、Chainabuse 24 小時），失敗的結果不快取；
  Chainabuse 被限流後一小時內不再呼叫；每個使用者每分鐘最多查 10 次。
- **每張卡片都附上該服務官網的連結。** 就算 API 額度用完，也能點過去，用你信任的那一家深入查詢。

### 隱私與安全

- 查詢的地址會送到三家服務，Address Lens 不會記錄地址。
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

結果來自第三方，僅供參考，不構成法律、法遵或投資建議。Address Lens 與 GoPlus、Chainalysis、Chainabuse、TRM Labs 沒有任何關係。
