# pi-win-sandbox

專為公司 Windows 環境設計的 **Pi CLI (`@earendil-works/pi-coding-agent`) 原生沙盒套件**。
完整移植 OpenAI Codex 的 Windows Restricted Token 隔離機制，並額外提供 Windows AppContainer 核心級斷網模式：

- **免 WSL2、免 Docker、免 MXC、免本機系統管理員（Admin）權限**
- **免安裝 `@openai/codex`、免裝 Rust/Visual Studio**（零 npm 外部依賴，原生 helper 直接以 Windows 內建 `.NET Framework csc.exe` 編譯）
- 支援**檔案工具路徑守衛**、**OS 核心級檔案隔離**、**環境變數金鑰清除**與**本機 HTTP/HTTPS 網域白名單 Proxy**

---

## 安全隔離架構

### 1. Pi 內建檔案工具層（雙模式皆啟用）
攔截 `read`、`write`、`edit`、`grep`、`find`、`ls`：
- **預設限 workspace 內讀寫**（阻擋跳出專案目錄、阻擋 `\\.\` 裝置路徑）
- **Symlink / NTFS Junction 防逃逸**：沿真實路徑（`realpathSync.native`）解析目標與父目錄
- **敏感檔案保護**：預設禁止讀寫 `.env`、`.env.*`、`*.pem`、`*.key`、`id_rsa`、`id_ed25519`、`.npmrc`、`.pypirc`、`.netrc`、`credentials.json`（例外放行 `.env.example` / `.env.sample` / `.env.template`），且禁止寫入 `.git/` 與 `.pi/`；並自動過濾 `grep`/`find`/`ls` 輸出中意外出現的敏感檔名

### 2. Shell 執行層雙模式（`bash`、`powershell` 與 `!` 指令）

| 能力 | `restricted`（預設，移植 Codex `unelevated`） | `appcontainer`（嚴格離線模式） |
|---|---|---|
| 需要 Admin 權限 | **否** | **否** |
| 跨專案身分隔離 | **每專案獨立 SID**（依 workspace 與寫入設定雜湊衍生，A/B 專案不累積權限） | **每專案獨立 AppContainer Profile**（`PiWinSandbox.<hash>`，A/B 專案完全互隔） |
| 檔案寫入隔離 | **OS 核心級**（`CreateRestrictedToken` + `WRITE_RESTRICTED` + NTFS ACL，並對 `.env`/`.git` 加 DENY Write ACE） | **OS 核心級**（AppContainer SID 僅授權該 workspace 與專屬 temp） |
| 檔案讀取隔離 | Pi 檔案工具層鎖在 workspace；Shell 子行程可讀系統與一般工具鏈 | **OS 核心級**（Shell 子行程預設連其他專案、個人文件、`.ssh` 都無法讀取） |
| 網路存取控制 | **Proxy / 環境變數層**（預設 `proxy-off` `127.0.0.1:9` + 套件管理器離線旗標；支援開啟本機網域白名單 Proxy，但非核心防火牆） | **OS 核心級完全斷網**（0 network capabilities，連 `curl --noproxy` / Raw TCP Socket 都被 Windows kernel 直接拒絕） |
| Fail-Closed 保證 | 必要 ACL、Job Object 或啟動前 Token 驗證失敗即終止子行程 | 同左，且 **絕不自動降級** 為 `restricted` |
| 憑證環境變數清除 | 自動移除 `ANTHROPIC_*`、`OPENAI_*`、`AWS_*`、`*_TOKEN`、`*_API_KEY`、`*_PASSWORD` 等 | 同左 |
| Shell 相容性 | PowerShell / Node.js / Python / Git / npm / pip（MSYS2 `bash.exe` 自動橋接為 PowerShell） | 原生 `cmd.exe` 與 Win32 原生工具（自動由 bash/PS 5.1 橋接為 `cmd.exe`） |

> **政策鎖定與防竄改設計**：
> - 安全策略統一存放在 `~/.pi/agent/win-sandbox.json`（或由環境變數 `PI_WIN_SANDBOX_LOCKED_POLICY` 指定的唯讀策略檔），刻意**不讀取**專案內的 `.pi/win-sandbox.json`。
> - 啟用 `"locked": true`（或透過 `install.ps1 -LockPolicy` / `PI_WIN_SANDBOX_LOCKED_POLICY`）後，**所有 CLI `--sandbox-*` 參數覆寫與 `/sandbox` 互動修改指令都會被拒絕**，僅保留 `status` / `log` / `check` 唯讀檢視。

---

## 公司電腦安裝步驟

### 方法一：一鍵安裝（推薦）
解壓縮 `pi-win-sandbox-v1.0.0.zip`（或 `git clone` 本倉庫）後，在資料夾內執行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

若要安裝時一併設定公司內網／套件庫白名單，或鎖定為核心離線 AppContainer 政策：

```powershell
# 開發者自用＋預設白名單
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -AllowDomains "registry.npmjs.org","*.corp.internal"

# 鎖定政策為嚴格 AppContainer 離線模式（禁止在執行期間透過 /sandbox 或 CLI 參數放寬）
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Mode appcontainer -LockPolicy
```

`install.ps1` 會自動完成：
1. 複製檔案到 `%USERPROFILE%\.pi\packages\pi-win-sandbox`（加 `-InPlace` 則原地安裝）
2. 必要時以 Windows 內建 `csc.exe` 編譯 `bin\pi-win-sandbox.exe`（加 `-Rebuild` 可強制重編）
3. 執行 `pi install` 註冊至 Pi CLI
4. 於 `~/.pi/agent/settings.json` 啟用原生 PowerShell 工具（保留 `.bak` 備份，不覆寫既有自訂 `defaultTools`）
5. 執行 `node .\test\verify.mjs` 驗證 22 項安全測試皆通過

> 如需自行產生離線部署 `.zip` 壓縮包，執行 `npm run package:zip`（或 `powershell -NoProfile -ExecutionPolicy Bypass -File .\package-release.ps1`），輸出位於 `dist\pi-win-sandbox-v1.0.0.zip`。

### 方法二：手動安裝
```powershell
# 1. 如尚未編譯原生 helper（或資安審核後自行從原始碼重編）
powershell -NoProfile -ExecutionPolicy Bypass -File .\native\build.ps1

# 2. 永久安裝給目前使用者（寫入 ~/.pi/agent/settings.json）
pi install C:\Users\<你>\tools\pi-win-sandbox

# 或單次試用
pi -e C:\Users\<你>\tools\pi-win-sandbox
```

並在 `~/.pi/agent/settings.json` 建議加入以下設定，讓模型在 Windows `restricted` 沙盒下直接使用原生 PowerShell 語法：

```json
{
  "defaultTools": ["-bash", "+powershell"]
}
```

### 驗證安裝
在一般 Windows 終端機執行：
```powershell
node .\test\verify.mjs
```
應看到 **28 passed, 0 skipped**（涵蓋路徑逃逸、NTFS Junction、白名單 Proxy、選單邏輯、鎖定政策、Fail-Closed 阻斷、A/B 跨工作區互隔實測，以及 AppContainer 核心斷網與外部讀取封鎖）。

---

## 日常使用方式

### 互動選單與 `/sandbox` 指令
在 Pi 會話中直接輸入：

- `/sandbox` — 開啟互動式選單（切換模式、管理白名單網域、檢視稽核紀錄、儲存設定）
- `/sandbox status` — 查看目前模式、白名單、Proxy 位址與 SID
- `/sandbox mode restricted` — 切換為 Restricted Token 模式（預設，支援 PowerShell/Node/Python 與網域白名單）
- `/sandbox mode appcontainer` — 切換為 AppContainer 嚴格核心離線模式
- `/sandbox net off` — 關閉對外網路
- `/sandbox allow registry.npmjs.org` — 將網域加入白名單並啟用 `allowlist` 模式（支援萬用字元 `*.corp.internal` 與指定埠號 `git.corp.internal:8443`）
- `/sandbox unallow registry.npmjs.org` — 移除白名單網域
- `/sandbox add-read C:\shared-libs` — 新增額外可讀目錄
- `/sandbox add-write D:\build-cache` — 新增額外可寫目錄
- `/sandbox log` — 查看本機 Proxy 最近的放行/封鎖稽核紀錄
- `/sandbox check` — 執行原生沙盒工具自我診斷
- `/sandbox save` / `/sandbox save global` — 儲存為此專案或全域預設政策

### CLI 啟動參數（單次覆蓋）
```powershell
# 預設：restricted 模式 + 全斷網 + 限 workspace 讀寫
pi

# 啟動時開啟嚴格 AppContainer 核心級斷網
pi --sandbox-mode appcontainer

# 啟動時開放特定公司內網/套件庫網域白名單
pi --sandbox-mode restricted --sandbox-net allowlist --sandbox-allow "registry.npmjs.org,*.corp.internal"
```

---

## 專案結構

```text
├── package.json              # Pi Package 清單（零 npm 外部依賴）
├── native/
│   ├── PiWinSandbox.cs       # Windows 原生 Win32 沙盒執行器（Restricted Token + AppContainer）
│   └── build.ps1             # 使用 Windows 內建 csc.exe 編譯
├── bin/
│   └── pi-win-sandbox.exe    # 編譯完成的輕量執行檔
├── src/
│   ├── index.ts              # Pi Extension 主程式（工具攔截、/sandbox 指令、狀態列）
│   ├── config.ts             # ~/.pi/agent/win-sandbox.json 策略管理
│   ├── path-guard.ts         # 路徑正規化、symlink/junction 防護與敏感檔規則
│   ├── proxy.ts              # 本機 127.0.0.1 HTTP/HTTPS CONNECT 網域白名單 Proxy
│   └── runner.ts             # 沙盒行程包裝、環境變數清除與 Shell 橋接
└── test/
    └── verify.mjs            # 22 項端對端安全驗證腳本
```

---

## 已知限制與注意事項

1. **隔離範圍（Extension 層 vs 整支 Pi 程序）**：本套件在 Host Pi 內以 Extension 攔截所有內建檔案工具並將 Shell 子行程關入 OS 沙盒，因此 **Pi 主程序本身及其他第三方 Extension 仍在 Host 權限下執行**；若你的威脅模型要求連 Pi 主程序與第三方外掛都關入沙盒，需於啟動 Pi 外層再包一層容器或 AppContainer。
2. **檔案系統需求**：`restricted` 與 `appcontainer` 的核心檔案隔離仰賴 **NTFS ACL**，請將專案放在 NTFS 磁碟（例如一般 `C:\`、`D:\`），勿放在 exFAT/FAT32 隨身碟。
2. **`restricted` 模式的網路邊界**：在無 Admin 下無法新增 Windows 防火牆/WFP 規則，因此 `restricted` 的網域白名單是透過 Proxy 環境變數攔截（適用於 `git`、`npm`、`pip`、`curl`、`node`、`python` 等正常開發工具）；若要執行**完全不可信的二進位程式**，請切換為 `/sandbox mode appcontainer` 以獲得 Windows 核心級強制斷網與讀取隔離。
3. **`appcontainer` 模式的工具鏈注意事項**：
   - 無 Admin 下 Windows 不允許 AppContainer 連 `127.0.0.1`，故 `appcontainer` 固定為完全斷網。
   - MSI 安裝於 `C:\Program Files\nodejs` 的 Node.js 預設不含 `ALL APPLICATION PACKAGES` 讀取權限，若需在 `appcontainer` 內執行 Node/Python，建議使用免安裝版或安裝於使用者目錄（如 `nvm`/`fnm`/Portable Python），並透過 `/sandbox add-read <工具目錄>` 授權。
4. **公司 EDR / AppLocker**：`bin\pi-win-sandbox.exe` 體積小且原始碼單一透明（[native/PiWinSandbox.cs](native/PiWinSandbox.cs)），若公司端點防護攔截未簽章執行檔，可將該檔案提交公司 IT 白名單或內簽。
