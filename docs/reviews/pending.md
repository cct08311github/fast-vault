# 發佈前還沒審過的部分

2026-12-27 對照審查紀錄查過。正式發佈前，這些都要用 `ai-review` 審過。

- `docs/reviews/fable-code-6.md` 沒有寫到的提交一律待審。被審的提交不會寫進它自己的紀錄，所以最後一次的結果看合併用的 PR。
- 2026-12-30 核對 fast-common 定案版 `f60e38a`。`fast-ui`、`fast-look`、`fast-log` 及共用設定共 49 個檔案，已對應到定案版 9 段獨立審查收據，僅沿用相同來源與範圍。[先前的候選版比對](https://github.com/cct08311github/fast-vault/blob/0235f2f10e62213a8fb70dc14879c931436cc624/docs/HANDOFF.md)不代表整個候選版可沿用。FastVault 如何使用這三個套件仍須另審。
- 沒有送審紀錄的檔案：`.githooks/pre-push`、`.github/workflows/public-check.yml`、`.public-check-allow`、`.gitattributes`、`.gitignore`、`crates/vault-core/tests/data/argon2_vectors.txt`、兩個圖示檔、`check.yml` 打包試用檔的部分，以及一次早期的 `Cargo.lock` 修改。
- `982ce4d` 的 15 段全版報告與三項資產的確認依據仍待核實。`900ba8f` 的 Code Review 已通過，整合差異與全版獨立審查仍待完成。須在實際交付的版本核對範圍及收據。
