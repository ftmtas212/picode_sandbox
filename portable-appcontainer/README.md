# Pi Safe for Windows x64

這個可攜包用 Windows AppContainer 啟動整個 Pi CLI 和子程序，含 Node.js 與 Pi。開發者在打包時把政策編入 pi-safe.exe。使用者把整包解壓到自己的本機 NTFS 目錄，透過該執行檔啟動。已設定權限或公司程式執行控管可能影響結果，第一次請在實際使用的電腦執行自測。

## 開發者打包

使用 Windows x64、Windows PowerShell、.NET Framework 4.x 的 csc.exe、PATH 上的 node.exe 及已安裝的 Pi npm 套件。這版以 Node 24.18.1 與 @earendil-works/pi-coding-agent 1.6.1 驗證。使用新輸出目錄，避免把舊專案、狀態或憑證打包。發送前確認附帶的執行環境與第三方套件符合公司的軟體發送規範。

~~~powershell
Copy-Item .\policy.json .\company-policy.json
notepad .\company-policy.json
.\build.ps1 -Policy .\company-policy.json -Output .\company-release
~~~

非預設 Pi 安裝位置可用 -PiPackage 指定含 package.json 及 dist\bundle\cli.js 的套件根目錄。請在乾淨交付副本的 workspace 或 reference 中放入預期交付的檔案。state 要保持空白。使用者端不需要編譯器、npm、WSL2、Docker、MXC 或 Git Bash。

## 政策

| 欄位 | 設定 |
| --- | --- |
| workspaceAccess | read-write 或 read-only。workspace 是 Pi 的固定工作目錄。 |
| referenceAccess | read-only 或 none。reference 供放參考資料。 |
| modelEndpoint | 允許的單一 HTTPS Chat Completions **完整網址**，例如 https://models.example.com/v1/chat/completions。空字串為離線自測版。 |
| modelId | 端點接受的模型 ID。離線版留白。 |
| apiKeyEnvironment | 啟動器從此名稱的主機環境變數取得 bearer 金鑰。免驗證的核准端點可留白。政策只存變數名。 |

模型欄位空白的預設包可直接自測。正式打包時請填寫實際端點及 ID。外層轉送程式接收沙箱發來的模型請求，檢查模型 ID，僅向設定的 URL 發出 POST，拒絕重新導向。使用 Windows/.NET 的 TLS 憑證驗證。沙箱內不授予任何網路 capability。能呼叫模型的程序仍能將它讀到的資料送至該模型，並消耗該帳戶配額。

## 使用者啟動

在解壓後的資料夾內開啟一般 PowerShell。把要工作的檔案放入 workspace，把額外參考檔放入 reference。自測使用臨時假資料及記憶體中的模擬回覆，不需要模型金鑰。

~~~powershell
.\pi-safe.exe --self-test
~~~

預期看到 Pi 版本、PI_SAFE_MODEL_OK 及 PASS。正式包可在目前使用者工作階段設定開發者指定的金鑰環境變數，再執行以下命令。啟動器會開一個新的 Pi 主控台視窗，關閉 Pi 時該次工作階段的其餘子程序也會終止。關閉啟動器亦會終止子程序。

~~~powershell
.\pi-safe.exe
~~~

沙箱檢查失敗時，請保存錯誤訊息。公司裝置上的應用程式管控可以封鎖整個執行檔。使用者端無須調整公司原則。模型認證支援 OpenAI 相容的 Chat Completions 與 bearer 金鑰。任意網站、OAuth 登入、git fetch、npm install 都沒有獨立對外連線權。Pi 的 bash 工具名稱沿用 CLI 介面，命令由 Windows cmd.exe 執行，請使用 cmd 語法。啟動器不會改寫使用者的 settings.json 或 models.json。

## 權限邊界與本機狀態

- 此政策約束透過原版 pi-safe.exe 建立的程序。能以本人帳號任意執行程式的使用者仍可直接執行其他軟體、改包或自行重建。需要讓人員也無法繞過政策時，必須有公司裝置管控或受控的遠端執行環境。
- 授權的資料夾相對於執行檔固定定位。runtime 授予讀取與執行，state 可讀寫以保存設定、快取和工作階段。Windows 本來就開放給 AppContainer 的系統資源及其他已明確授權給 AppContainer 的檔案也可能可讀。自測驗證代表性檔案，無法證明每一個主機檔案都私密。
- 啟動器用政策內容與安裝路徑產生每使用者的 AppContainer 設定檔，並在套件子目錄增加該 SID 的 NTFS 權限。Windows 會保留設定檔。刪除資料夾並不會移除 Windows 的設定檔。移動或重新打包會使用新的識別碼。
- 請用本機使用者自己的乾淨目錄展開，每包使用獨立工作區。勿使用接合點、符號連結、硬連結、共用的寬鬆 ACL 或指向主機敏感資料的映射來準備套件。套件根路徑及固定授權目錄會檢查 reparse point。檔案系統沿用 Windows 的 AppContainer 存取規則。
- 自測會以 Node 及其子程序實測工作區、參考目錄、外部私人檔與主機端已驗證可接受連線的 loopback listener。每次啟動的測試由模擬模型要求 Pi 執行 cmd 命令，核對工具輸出後才回傳最終串流。在未提供實際模型端點時，無法測到公司 TLS、代理或供應商認證。

開發者可在原始碼目錄執行 node test-broker.mjs。測試會使用本機假端點，檢查並行請求、取消、原始 JSON 位元組、模型 ID、429 狀態與 Retry-After 標頭。每筆請求上限為 16 MiB，支援六條同時使用的管線。
