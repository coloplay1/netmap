# RackTrace 協作指南

本文件適用於整個儲存庫。與使用者溝通、介面文字和使用手冊以繁體中文為主。

## 接手工作

1. 先讀 [HANDOFF.md](HANDOFF.md) 找出上次停在哪裡，再讀 [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) 和 [ROADMAP.md](ROADMAP.md) 核對實作位置與驗收條件。
2. 比對工作分支、未提交的修改、[main 的版本檔](https://github.com/coloplay1/netmap/blob/main/version.json)、[未合併的 PR](https://github.com/coloplay1/netmap/pulls) 與 [Actions](https://github.com/coloplay1/netmap/actions)。若與交接紀錄不一致，先確認後續提交及發布結果。
3. 依使用者這次指定的範圍繼續。保留既有工作。公開文件中的待辦只描述進度，發布、合併和實際內網操作依使用者的授權執行。

## 修改原則

- 維持單檔網頁可獨立使用。變更服務 API 時，也檢查離線、舊服務、唯讀與切換專案的行為。
- 保留舊專案的設備、埠位、線路識別碼與人工設定。涉及歷史事件時，用合成資料驗證跨版本讀取、原始事件、時間軸和統計。
- 公開程式、測試、文件與 PR 使用虛構資料。避免帶入真實內網圖、員工資訊、認證資料、監控資料庫或原始封包。
- 問題修正應補足可重現原情況的測試。只修改交接文件時，檢查路徑、連結、指令及版本描述，沿用目前的產品版號。

## 測試

完整步驟以 [test.yml](.github/workflows/test.yml) 為準。下列命令對應 Linux 測試環境的 Python 3.12 和 Node.js 22，請在獨立測試環境、儲存庫根目錄執行。

```bash
python -m pip install pysnmp paramiko psutil
npm install --no-save playwright@1
npx playwright install --with-deps chromium
mkdir -p tools/netmap-snmp/web
cp index.html tools/netmap-snmp/web/index.html
(cd tools/netmap-snmp && python selftest_ops.py)
```

在第一個終端機啟動使用暫存資料的測試服務。等畫面出現 `server ready` 後，在第二個終端機從儲存庫根目錄執行瀏覽器測試。測試完用 Ctrl+C 停止第一個終端機的服務。

```bash
# 終端機一
python tests/run_server.py --serve
```

```bash
# 終端機二
node tests/smoke.js http://127.0.0.1:18799/
```

瀏覽器測試會自行固定語系（`C.UTF-8`）與時區（Asia/Taipei），並擋掉 127.0.0.1／localhost 以外的連線，不依賴 Google Fonts 或線上的 version.json。新增測試時：

- 等畫面用 `until()`、`waitForSelector` 這類條件等候，不要寫固定秒數的 `waitForTimeout`。
- 手動設定 `ui.live` 之後還要點擊或等候時，先把 `demoLive` 固定成同一份資料（服務模式則停掉 `livePoll`），以免每 5 秒的範例刷新或輪詢把它蓋掉。
- 測試中途若暫時換掉 `S`，記得連同線路索引 `I` 一起還原。

懷疑測試不穩時用 `bash tests/repeat.sh 5` 連跑五次。加上第二個參數（例如 `bash tests/repeat.sh 3 6`）會同時用忙碌行程佔滿 CPU，模擬很慢的 CI 機器。紀錄寫在 `tests/.repeat/`。

若環境無法跑完整測試，記下已完成的項目，確認對應提交的 CI 結果。區分合成資料驗證與實機驗證。

## 版本與發布

- 產品改版時檢查 [index.html](index.html) 的版本常數與 `CHANGELOG`、[version.json](version.json) 的版本、日期及下載位置，以及 [netmap_server.py](tools/netmap-snmp/netmap_server.py) 的服務版本。依該次變動同步相關項目。
- 修改 [手冊來源](docs/manual.src.html) 後，在根目錄執行 `python scripts/build_manual.py`，連同產出的 [manual.html](manual.html) 一起檢查。版本或更新紀錄變更時也要重新產生手冊。
- 變更打包內容時，同步 [Python ZIP](tools/netmap-snmp.zip)。檢查壓縮檔完整性、`netmap/web/index.html` 和隨附的服務原始碼。Windows 建置流程會直接上傳儲存庫中的 ZIP。
- 依變更範圍核對 [Windows 工作流程](.github/workflows/snmp-exe.yml) 和 [PDF 工作流程](.github/workflows/manual-pdf.yml) 的觸發路徑。單獨修改這四份根目錄 Markdown 文件不會觸發這兩個建置流程。
- 需要正式發布時，確認通過測試的提交與待合併版本一致。合併後分別驗證網站、對應工作流程及下載檔案。交接時將「測試通過」「已合併」「已發布」分開記載。

## 完成工作或換對話前

有進度變化時，將核對日期、版本、分支或 PR、測試結果、尚未完成的項目和下一步更新到 [HANDOFF.md](HANDOFF.md)。範圍或優先次序改變時更新 [ROADMAP.md](ROADMAP.md)，架構或資料位置改變時更新 [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md)。保留可追溯的提交或 PR 連結，避免只留下本機暫存路徑。
