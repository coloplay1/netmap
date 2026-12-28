# RackTrace 開發交接

> 新對話可直接貼上這段話
> 請接續 GitHub 的 coloplay1/netmap。先讀主分支的 AGENTS.md、HANDOFF.md、PROJECT_CONTEXT.md 和 ROADMAP.md，核對最新版本、未合併 PR 和測試結果，簡述上次停在哪裡及下一步。依我這次的要求繼續。

## 最近一次核對 · 2026-12-28（台北時間）

這是交接當時的紀錄。接手時先查 [主分支版本](https://github.com/coloplay1/netmap/blob/main/version.json)、[開啟中的 PR](https://github.com/coloplay1/netmap/pulls) 和 [Actions](https://github.com/coloplay1/netmap/actions)。若 GitHub 已有後續變更，請依最新狀態更新下表。

| 項目 | 已核對的狀態 |
| --- | --- |
| 主分支的產品版本 | 網頁 v3.68.4、Windows 服務 v1.20.42（ac7d65d，[#24](https://github.com/coloplay1/netmap/pull/24) 已合併）。 |
| 進行中的功能 | 分支 `claude/lan-access-hardening`，目標為網頁 v3.68.5、服務 v1.20.43：檢查連線的 Host（防 DNS rebinding）、可設定其他允許的網址名稱；全新安裝預設要檢視連結或密碼才能看，舊安裝維持原設定並提醒。尚未合併或發布。<br>[#21](https://github.com/coloplay1/netmap/pull/21) 在 `codex/archive-369`，目標為網頁 v3.69.0，尚未合併或發布。v1.20.42 已被 #24 使用；若 `claude/lan-access-hardening` 先合併，#21 要改用服務 v1.20.44。<br>[#25](https://github.com/coloplay1/netmap/pull/25) 是 #24 發布後的交接紀錄，尚未合併，與這份交接文件會衝突，內容以較新的為準。 |
| 已完成的驗證 | `claude/lan-access-hardening`：Linux 上 `selftest_ops.py` 與 `tests/smoke.js` 全部通過（含新增的 Host、檢視權限與提醒測試）。**未驗證**：Windows 實機的網域名稱判斷（登錄檔 Tcpip 的 Domain）、實際辦公室內網、惡意網頁的完整攻擊流程。 |
| 待辦 | `claude/lan-access-hardening` 與 #21 等待專案負責人決定是否合併。兩者會在 `version.json`、`CHANGELOG`、`manual.html` 與 ZIP 衝突，後合併的那個要重新調整版號並重建手冊與 ZIP。合併後，用內部 DNS 別名開啟服務的人要先把名稱加到「其他允許的網址名稱」。 |

## 接續 #21

使用者希望從待確認清單移除已長期穩定的單台設備，同時保留中斷統計、時間軸及匯出。實作與驗收條件見 [ROADMAP.md](ROADMAP.md)。接手時依 PR 狀態選擇下一步。

- **仍開啟**　先比對最新提交與測試對象。若只需調整功能，沿用原分支，保留既有修改。若要發布，核對本次發布範圍和授權，確認最新測試通過、差異符合預期，再合併。
- **已合併**　用合併提交查 [Actions](https://github.com/coloplay1/netmap/actions)。分別核對 Tests、Pages、Manual PDF 與 Windows 建置。查看[網站版本](https://coloplay1.github.io/netmap/version.json)、[手冊](https://coloplay1.github.io/netmap/manual.html#e-incidents)、[PDF 發布頁](https://github.com/coloplay1/netmap/releases/tag/manual-latest)和 [Windows 與 ZIP 發布頁](https://github.com/coloplay1/netmap/releases/tag/snmp-latest)。檢查同名檔案的更新時間、版本及可用的雜湊值。
- **已關閉且未合併**　先讀 PR 的關閉原因與後續討論，確認是否有替代 PR，避免重做或重複發布。

舊事故即使有恢復時間，也可能缺少可靠的連續 Ping 樣本。#21 從新版服務開始累計。使用者可在「排障 → 網路事故」預覽並勾選已自行核實穩定的舊案。實際使用這項功能需更新本機監控服務。

## 下次交接

更新上方核對日期、版本與待辦，移除已失效的分支指示。若工作停在一半，記下可找回的分支或提交、已跑的測試、失敗原因與下一個可執行步驟。工作區中尚未提交的變更請明確標記。請勿把機密資料或對話全文貼到公開儲存庫。
