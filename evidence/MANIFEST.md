# 证据清单（evidence/）

本单证据为文本日志与 JSON，无截图（无 PNG）。字节数与 SHA-256 如下，
均由 `scripts/write_evidence_manifest.py` 生成，可重新运行核对。

| 文件 | 类型 | 字节 | SHA-256 |
| --- | --- | ---: | --- |
| 01-fmt-check.log | text log | 296 | 03b7ea3b2a914925dbb37d7483f1dc3ad846363db370e62082c2ede0f9c4d42d |
| 02-validate-module.log | text log | 979 | ce3eecbffddd3c69801b3750866542e67bb30d3f76c12e0ac8912772c64a38d7 |
| 03-validate-dev.log | text log | 1026 | efae1fee1cccf47d70ff45ca7cfc813471aff64e19da182e174860172e7b452c |
| 04-plan-offline.log | text log | 16797 | bad411c931bb22cad2c0d3260bf599487a6dd3b53aedd98852baa10aa4d86aac |
| 05-plan-semantics.log | text log | 6094 | af9de57a1da285c55a7bcebafa75367230193348d0a3cd5d2a50fc0928f8dbde |
| 06-ram-boundary.log | text log | 2721 | c56a47c7cf350cbc80701d98831b54e551cbb12e300c61e51367a372db3b02f6 |
| 07-unittest.log | text log | 6172 | bbe741db351bab3a4c9f5baaea34400ae9180597887f8dca3989942c2a575002 |
| 08-render-policies.log | text log | 769 | d05e363e303bf1f3b8cb57a8395c52b0c0f4a2144d8ada9eb1086b739a8a7685 |
| 10-ac2-ops-decrypt-cmk-app.log | text log | 3274 | f8123f734613eb271d6b3242b7d87e3a1e3ad5200366e3baa85c1759e5047bb4 |
| 11-ac3-app-secret-scope.log | text log | 4296 | bda82be3eb05ba9f1e0e9929185b4b068872bdba492b5265eeb6678bfb0392ea |
| 12-cloud-endpoint-probe.log | text log | 1223 | b04e9cfa91eb0e0c7cbc62f95ec79c1e010df183f7f2d23ef7daed02f4a3d598 |
| 13-negative-control.log | text log | 1237 | ff847af0c7958f04e2ead5e1af7266c9956c56e352e2fd4d6726cfed85c195e8 |
| ac-invocations.json | json | 9836 | 63d38670216cb2ab5ff746b6bc59c3a69bc61bc24c9f532c56e1182c24cf0cd2 |
| ram-evaluation.json | json | 14679 | 90c87841fde748e43eefe6599dc4c433ca3606f1343bf26e4fd252f1aafca376 |

图片数量：0（无截图需求时此项为 0）。
