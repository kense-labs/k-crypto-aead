# 有限域契约验证

- 实现提交 `73eb87b0c2a274152e2ce2e18ec5d31817d24df0`，工具 `k v0.2.2-1-gad64ed9-dirty (runtime 2f7840622c2e)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为RFC 8439 ChaCha20-Poly1305，32 字节密钥、12 字节 nonce，附加数据和 16 字节标签。调用方须保证同密钥下 nonce 唯一。未做侧信道审计，仅供实验。
- [独立判据及枚举](model.k) 生成 153 个观察值，期望为真的有 1 个，为假的有 152 个。
- 输入边界为cryptography 51.0.1 固定向量及 19 字节密文和标签的所有单比特翻转。
- 契约文件 SHA-256 为 `4771afe8d07caa3ee5addba47bbb6dba8df233dbca2c69f7ad67467b50ac1046`。

## 结果

```text
states: 305 generated, 153 distinct, 0 left on queue, depth 2
actions (times enabled): Done=152 Evaluate=152
VERDICT: PASS
states: 307 generated, 154 distinct, 0 left on queue, depth 2
actions (times enabled): Done=153 Evaluate=153
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if diff != 0 { return false; }` 改为 `    if diff == 255 { return false; }` 后，第 25 号观察值出现反例。预期 0，实际 1，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
