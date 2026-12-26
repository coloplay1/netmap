# RackTrace 開發交接

> 新對話可直接貼上這段話
> 請接續 GitHub 的 coloplay1/netmap。先讀主分支的 AGENTS.md、HANDOFF.md、PROJECT_CONTEXT.md 和 ROADMAP.md，核對最新版本、未合併 PR 和測試結果，簡述上次停在哪裡及下一步。依我這次的要求繼續。

## 最近一次核對 · 2026-12-26（台北時間）

這是交接當時的紀錄。接手時先查 [主分支版本](https://github.com/coloplay1/netmap/blob/main/version.json)、[開啟中的 PR](https://github.com/coloplay1/netmap/pulls) 和 [Actions](https://github.com/coloplay1/netmap/actions)。若 GitHub 已有後續變更，請依最新狀態更新下表。

| 項目 | 已核對的狀態 |
| --- | --- |
| 主分支的產品版本 | 網頁 v3.68.2、Windows 服務 v1.20.40。手機、筆電、平板與「僅記錄／停用監控」設備的歷史單機 Ping 離線自動歸類為「一般離線（僅記錄）」，不列入拓樸待確認標籤與故障統計，並提供舊服務前端回退。 |
| 進行中的功能 | [#23](https://github.com/coloplay1/netmap/pull/23) 在 `claude/test-stability`，目標為網頁 v3.68.3、服務 v1.20.41。內容是穩定化測試（固定語系與時區、擋外部連線、移除固定秒數等候、新增 `tests/repeat.sh`），並修正關閉首頁後縮放時線路索引沒有還原的錯誤。已開 PR，尚未合併或發布。<br>[#24](https://github.com/coloplay1/netmap/pull/24) 在 `claude/iso-home-hud`（建立在 #23 之上）目標為網頁 v3.68.4、服務 v1.20.42：2.5D 家庭模式上方狀態列新增外網下載／上傳、無線／有線裝置數、Wi-Fi 發射器在線數與最耗頻寬裝置，可點擊定位；公司模式不變。需先合併 #23。已開 PR，尚未合併或發布。<br>[#21](https://github.com/coloplay1/netmap/pull/21) 在 `codex/archive-369`，目標為網頁 v3.69.0，尚未合併或發布。合併前要把網頁與服務版本調到未使用的號碼（#23 用 v1.20.41、家庭狀態列用 v1.20.42）。 |
| 已完成的驗證 | #23：本機合成資料測試通過。`selftest_ops.py` 通過；`tests/run_server.py --serve` + `node tests/smoke.js` 一般執行 3 次都是 125/125；用 6 個忙碌行程佔滿 CPU 連跑 7 次也都是 125/125（服務自我測試同樣通過）。修正前 main 在沒有 UTF-8 語系的環境每次都失敗 1 項（下載檔名）。待核對 #23 的 GitHub Actions。<br>家庭狀態列：`selftest_ops.py` 通過；`tests/repeat.sh` 一般 2 次、佔滿 CPU 2 次都是 126/126（新增一項家庭狀態列測試）；已重拍 `manual/gamemode-home.jpg`。<br>#21：本機合成資料驗證全數通過（見該 PR）。兩者都未驗證實際辦公室內網。<br>main 的 v3.68.2 / v1.20.40（dadfa1c）：Tests、Pages、Manual PDF 與 Windows 建置都成功，`snmp-latest` 已有 `RackTrace-Setup-1.20.40.exe`。 |
| 待辦 | #23、家庭狀態列與 #21 都等待專案負責人決定是否合併。彼此會在 `version.json`、`CHANGELOG`、`manual.html` 與 ZIP 衝突，後合併的那個要重新調整版號並重建手冊與 ZIP。 |

## 接續 #21

使用者希望從待確認清單移除已長期穩定的單台設備，同時保留中斷統計、時間軸及匯出。實作與驗收條件見 [ROADMAP.md](ROADMAP.md)。接手時依 PR 狀態選擇下一步。

- **仍開啟**　先比對最新提交與測試對象。若只需調整功能，沿用原分支，保留既有修改。若要發布，核對本次發布範圍和授權，確認最新測試通過、差異符合預期，再合併。
- **已合併**　用合併提交查 [Actions](https://github.com/coloplay1/netmap/actions)。分別核對 Tests、Pages、Manual PDF 與 Windows 建置。查看[網站版本](https://coloplay1.github.io/netmap/version.json)、[手冊](https://coloplay1.github.io/netmap/manual.html#e-incidents)、[PDF 發布頁](https://github.com/coloplay1/netmap/releases/tag/manual-latest)和 [Windows 與 ZIP 發布頁](https://github.com/coloplay1/netmap/releases/tag/snmp-latest)。檢查同名檔案的更新時間、版本及可用的雜湊值。
- **已關閉且未合併**　先讀 PR 的關閉原因與後續討論，確認是否有替代 PR，避免重做或重複發布。

舊事故即使有恢復時間，也可能缺少可靠的連續 Ping 樣本。#21 從新版服務開始累計。使用者可在「排障 → 網路事故」預覽並勾選已自行核實穩定的舊案。實際使用這項功能需更新本機監控服務。

## 下次交接

更新上方核對日期、版本與待辦，移除已失效的分支指示。若工作停在一半，記下可找回的分支或提交、已跑的測試、失敗原因與下一個可執行步驟。工作區中尚未提交的變更請明確標記。請勿把機密資料或對話全文貼到公開儲存庫。
