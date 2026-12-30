# 發佈前審查追蹤

以下為 2026-12-27 盤點及 2026-12-30 複核結果。正式發佈前須以 `ai-review` 核對全版及交付差異。

- `docs/reviews/fable-code-6.md` 沒有寫到的提交一律待審。被審的提交不會寫進它自己的紀錄，所以最後一次的結果看合併用的 PR。
- 2026-12-30 核對 fast-common 定案版 `f60e38a`。`fast-ui`、`fast-look`、`fast-log` 及共用設定共 49 個檔案，已對應到定案版 9 段獨立審查收據，僅沿用相同來源與範圍。[先前的候選版比對](https://github.com/cct08311github/fast-vault/blob/0235f2f10e62213a8fb70dc14879c931436cc624/docs/HANDOFF.md)不代表整個候選版可沿用。FastVault 如何使用這三個套件仍須另審。
- 原盤點未列入紀錄的檔案及範圍包括 `.githooks/pre-push`、`.github/workflows/public-check.yml`、`.public-check-allow`、`.gitattributes`、`.gitignore`、`crates/vault-core/tests/data/argon2_vectors.txt`、兩個圖示檔、`check.yml` 打包試用檔的部分，以及一次早期的 `Cargo.lock` 修改。
- `982ce4d` 的 15 段全版報告、處置及三項資產的確認依據仍待核實。整合差異首輪 `9721d7c` 三段、第二輪 `7fe7296` 四段報告已收齊，調整後通過非作者 Code Review（至 `22b0f0e`）。第三輪結果及有效收據以實際交付提交為準，見 [#14](https://github.com/cct08311github/fast-vault/issues/14) 及對應 PR。全版驗收另需核對未變動檔案及相依套件的審查證據。
