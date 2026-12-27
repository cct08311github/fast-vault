# 發佈前還沒審過的部分

2026-12-27 對照審查紀錄查過。正式發佈前，這些都要用 `ai-review` 審過。

- 固定使用的 fast-ui（`e427e46`）還沒送過；fast-look 只審過較新的 `65332d9`。等 fast-common 審過的新提交定下來，換過去就一起解決。
- 沒有送審紀錄的檔案：`.githooks/pre-push`、`.github/workflows/public-check.yml`、`.public-check-allow`、`.gitattributes`、`.gitignore`、`crates/vault-core/tests/data/argon2_vectors.txt`、兩個圖示檔、`check.yml` 打包試用檔的部分，以及一次早期的 `Cargo.lock` 修改。
- 多數較早的收據還沒核實，最後要在發佈的提交上補齊。
