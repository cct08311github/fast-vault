# 發佈前還沒審過的部分

2026-12-27 對照審查紀錄查過。正式發佈前，這些都要用 `ai-review` 審過。

- `docs/reviews/fable-code-6.md` 沒有寫到的提交一律待審。被審的提交不會寫進它自己的紀錄，所以最後一次的結果看合併用的 PR。
- 2026-12-30 更新：fast-ui、fast-look 與 fast-log 使用 fast-common 定案版 `f60e38a`。只有這三個套件與它們用到的工作區設定和候選版 `f4ea945` 相同（比對方式見[交接文件](../HANDOFF.md)），其他部分不同，不可據此沿用整個候選版的收據。原紀錄中 fast-ui（`e427e46`）未送審，fast-look 只審過較新的 `65332d9`。全版送審時逐一核實三個套件的全部程式碼都有收據，沿用既有收據時須從已審基準連續涵蓋至定案提交。FastVault 整合另審。
- 沒有送審紀錄的檔案：`.githooks/pre-push`、`.github/workflows/public-check.yml`、`.public-check-allow`、`.gitattributes`、`.gitignore`、`crates/vault-core/tests/data/argon2_vectors.txt`、兩個圖示檔、`check.yml` 打包試用檔的部分，以及一次早期的 `Cargo.lock` 修改。
- 多數較早的收據還沒核實，最後要在發佈的提交上補齊。
