# 证据清单（evidence/）

本单证据为文本日志与 JSON，无截图（无 PNG）。字节数与 SHA-256 如下，
均由 `scripts/write_evidence_manifest.py` 生成，可重新运行核对。

| 文件 | 类型 | 字节 | SHA-256 |
| --- | --- | ---: | --- |
| 01-fmt-check.log | text log | 296 | c6d6aaf56fc4da93a94c5ebbf6a646f35b5ef36f075c6b050b60ff13628df5c6 |
| 02-validate-module.log | text log | 957 | 6846de6eae50a8950a33d3a8ba606c0beefa57f5f1a3cad86b516dce46584517 |
| 03-validate-dev.log | text log | 976 | 18769aa0cfca5299818b1510c6d9b3facedab2b8fddc413b7116670ce32f5c5f |
| 04-plan-offline.log | text log | 16797 | 4f8d43f7bcb24be097ba5a114c72ee9711239c578b9cb1c76ee4b8251bee7b0e |
| 05-plan-semantics.log | text log | 6333 | 0e262ba126d26ca6ec682c393b9f7463bf4a156a43d7f3f28b3589901ed73946 |
| 06-ram-boundary.log | text log | 3180 | 5f4a3659a908152bcd53d2eef6aa0926574f2f56dc5fd3dfa0695d053e4cf75c |
| 07-unittest.log | text log | 6937 | 99b86da3270e59fdb65f3a6e60451a4770ace6f27160eb27c0f448e06b99c588 |
| 08-render-policies.log | text log | 769 | c11dec77bdd7b585014a59c95051dea4a60cc7d0f15f1c73d539f20a96bebfe2 |
| 10-ac2-ops-decrypt-cmk-app.log | text log | 4291 | e3cf1714a27aa7c1aa4f32ed4adb0ac6d360ca79405ff9d361f1292ffad63329 |
| 11-ac3-app-secret-scope.log | text log | 4988 | fa21bf082efa4ece60cf7bf7ff9c1f8820f14206d4ab4ee498ef0bee6e5ba66f |
| 12-cloud-endpoint-probe.log | text log | 1223 | e61fb5150537a04b5234fa1ce901c294f51d3cca69f7af89884bff11c35ba2e7 |
| 13-negative-control.log | text log | 2899 | afcdbc70d80e90a5b6950e92b77c6eacea43b3ad3e42b71398a82b4bfdbb7171 |
| ac-invocations.json | json | 11964 | 333ccc59313aef3b27de826eae9ac7cc53787dc67e5261a330668983e03768b4 |
| ram-evaluation.json | json | 14649 | 151de51127dc41c902727ee19b3c204d89a46b199e34b6e43e539760ed2d56a6 |

图片数量：0（无截图需求时此项为 0）。
