# RackTrace 專案導覽

RackTrace 用來把設備、座位、機櫃、網路埠和實體線號對起來。IT 人員可從使用者報修的座位追到上游設備，核對監測結果，保留處理紀錄。介面與使用說明以繁體中文為主。

初次接手可先看 [README](README.md)、[功能清單](docs/FEATURES.zh-TW.md) 和 [故障查線設計](docs/fault-trace-plan.md)。最新進度見 [HANDOFF.md](HANDOFF.md)，跨版本工作見 [ROADMAP.md](ROADMAP.md)。

## 執行方式與資料位置

| 情境 | 資料在哪裡 | 適合驗證 |
| --- | --- | --- |
| [公開網頁](https://coloplay1.github.io/netmap/) 或直接開啟 [index.html](index.html) | 瀏覽器保存專案，可匯入與匯出專案檔 | 示範資料、拓樸、平面圖、機櫃與查線操作 |
| 本機監控服務提供的網頁 | 服務端按專案保存 `project.json` 與 SQLite `metrics.db` | 即時狀態、跨重啟歷史、權限、告警及網路事故 |
| Windows 程式與 Python 套件 | 使用同一組監控原始碼，打包時放入網頁 | 內嵌頁面與監控版本相容性、安裝及升級 |

專案 JSON 保存圖面和設備等資料。事故與歷史資料另存在服務主機，單獨匯出專案 JSON 無法還原事故資料庫。重現歷史問題時使用合成事件與獨立測試資料庫。

## 從現象找程式

| 症狀或任務 | 入口 | 相關測試 |
| --- | --- | --- |
| 縮放、標籤、座位與平面圖 | [index.html](index.html) 中的 `renderCanvas`、`renderPlan` | [maps.js](tests/maps.js)、[toolbar.js](tests/toolbar.js) |
| 總覽和排障顯示不一致 | `renderOverview`、`renderTriage`、`openIncidents`、`incState` | [overview.js](tests/overview.js)、[triage.js](tests/triage.js)、[incidents.js](tests/incidents.js) |
| 監控策略、Ping、通知 | [netmap_alert.py](tools/netmap-snmp/netmap_alert.py) 中的 `monitor_policy`、`Pinger`、`Monitor` | [monitor.js](tests/monitor.js)、[selftest_ops.py](tools/netmap-snmp/selftest_ops.py) |
| 事故重複、恢復、待確認筆數 | [netmap_incidents.py](tools/netmap-snmp/netmap_incidents.py) 中的 `Journal` 與 [netmap_server.py](tools/netmap-snmp/netmap_server.py) 的 `/api/incidents` | [incidents.js](tests/incidents.js)、[selftest_ops.py](tools/netmap-snmp/selftest_ops.py) |
| 服務、專案切換、權限 | [netmap_server.py](tools/netmap-snmp/netmap_server.py) 中的 `Store`、`Service`、`Handler` | [run_server.py](tests/run_server.py)、[smoke.js](tests/smoke.js) |
| 交換器與本機觀測的風暴訊號 | [netmap_storm.py](tools/netmap-snmp/netmap_storm.py)、[netmap_localstorm.py](tools/netmap-snmp/netmap_localstorm.py) | [selftest_ops.py](tools/netmap-snmp/selftest_ops.py) |

## 事故資料怎麼走

1. 監控服務取得樣本。策略判斷設備類型、告警時段、連續失敗與上游關聯。
2. 服務寫入事件，`Journal.sync` 配對中斷與恢復訊號，依時間和配線關係整理事故。`Journal.reconcile` 可在缺少恢復事件時記錄首次確認在線的時間。
3. `Journal.summary` 提供待確認筆數與圖面標記。`Journal.report` 提供清單、明細、統計與時間軸。修改分類時要交叉檢查這兩處及前端篩選。
4. 網頁透過 `/api/incidents` 讀寫。寫入時由服務端檢查編輯權限、專案識別碼與紀錄版本，避免跨專案或覆蓋舊畫面之後的更新。

## 維護時容易混淆的地方

- **即時連線與歷史事故**　設備已恢復仍可能留有多筆待確認。改列一筆時，以事故編號識別，另查同台剩餘筆數。
- **短暫離線與歸檔**　符合條件的桌機短斷、例行關機與僅記錄／停用監控設備（如手機、筆電）的單機離線只留紀錄。#21 的歸檔則保留原事故統計。相關版本狀態以交接文件為準。
- **觀測與推論**　Ping 無回應、管理通訊失敗和實體埠離線是不同訊號。上游關聯與舊圖面回溯屬推估。缺少恢復事件時應清楚標記時間不確定。
- **網頁與服務版本**　分別核對 [version.json](version.json)、網頁的 `APP_VERSION`、`MIN_EXE`、`EXE_VERSION` 及服務的 `VERSION`。新版服務才提供的功能要顧及舊服務與離線模式。
- **專案存檔欄位同步**　新增專案頂層欄位時，前端須同步加入 [index.html](index.html) 的 `normalize`、`projData` 與 `isoLocalSave`／`isoLocalMerge`（相容舊版監控服務），後端須同步加入 [netmap_server.py](tools/netmap-snmp/netmap_server.py) 的 `PROJECT_KEYS` 或 `PROJECT_OPT_KEYS`，否則存檔時會被 `_pack_project` 過濾掉。
- **連線來源與檢視權限**　服務把本機連線當成管理員，所以 `host_ok` 會先擋掉陌生的 Host（防 DNS rebinding）。新增對外網址或代理方式時要顧及這個檢查。`Store` 只在資料夾全空時才把 `view_required` 預設為開，不要改動既有安裝的設定。給其他電腦用的網址走 `share_urls`（可能含檢視權杖，不可寫進紀錄檔）。
- **保留人工排版座標**　使用者排好的設備位置不可被背景邏輯覆蓋：單台改埠／縮放、未配對框增刪單台（`drawUnz`）、拔線刪設備或重整頁面／輪詢同步時，只調整受影響的新項目或維持原位，不要自動觸發全域重排。

建置、測試和文件更新步驟見 [AGENTS.md](AGENTS.md)。
