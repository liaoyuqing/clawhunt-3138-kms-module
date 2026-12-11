# 证据清单（evidence/）

本单证据为文本日志与 JSON，无截图（无 PNG）。字节数与 SHA-256 如下，
均由 `scripts/write_evidence_manifest.py` 生成，可重新运行核对。

| 文件 | 类型 | 字节 | SHA-256 |
| --- | --- | ---: | --- |
| 01-fmt-check.log | text log | 296 | 1b9f8a625a676aa35b874d95b8672ab94506d848391525f8a37031f0b174576e |
| 02-validate-module.log | text log | 957 | f4b1e65fd286f89cc7e279336dea355c5ca4b347b691db75135daa15ba6db485 |
| 03-validate-dev.log | text log | 976 | 23a4da7bc7682c20ac0272d512a2f414a9b1644369ae93785a64c43265b0a2bc |
| 04-plan-offline.log | text log | 16797 | 653de5cc1a4681b1f0acd4b7efd0a047d67d4e396cca928aaafa3dbe46c6b615 |
| 05-plan-semantics.log | text log | 6094 | e981619ca8777cba3a09e2cc7aff2fb82cc756af04e8fff5b1987d85701f146f |
| 06-ram-boundary.log | text log | 2721 | e2e175ce7d34c3b2f314f4efbec84d7ed351c071aab90a9bca14a72af36ef8d3 |
| 07-unittest.log | text log | 6486 | cec0ec611f8bacb7a69832cdfa20247f4f8f4d05688e562b7717bfda41d8e2d4 |
| 08-render-policies.log | text log | 769 | 83d23bd238ef846fe139aac122997c06ec04b18e7e4dc0c06eddd473250d3394 |
| 10-ac2-ops-decrypt-cmk-app.log | text log | 3586 | 4af032fa38f189b341c8b105311e1eec5f41a3067e0397539de033da5c57f93d |
| 11-ac3-app-secret-scope.log | text log | 4340 | 02ec7418c42c509ecea3142b7e081510c9fc8aa15d3434038afa15b18c487492 |
| 12-cloud-endpoint-probe.log | text log | 1223 | e60bd770fbdf8746bef893d2188d8af8c65ddfd7a554dc9f6c63c49c3c80656e |
| 13-negative-control.log | text log | 1248 | fb18807c53b5e3c3a4d8f3aacd0c1d2d1d4109b4a396044892ba96fa2ae6aecb |
| ac-invocations.json | json | 10026 | fd1c2f44ff5f5f5eaf2cb6fb72374b609fdd5d49c03d12ba06d91debf9aa4fff |
| ram-evaluation.json | json | 14679 | 90c87841fde748e43eefe6599dc4c433ca3606f1343bf26e4fd252f1aafca376 |

图片数量：0（无截图需求时此项为 0）。
