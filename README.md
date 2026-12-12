# k-crypto-aead

K 语言的认证加密接口库。**实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

RFC 8439 ChaCha20-Poly1305，32 字节密钥、12 字节 nonce，附加数据和 16 字节标签。调用方须保证同密钥下 nonce 唯一。未做侧信道审计，仅供实验。

## 使用

```k
import crypto_aead from "kense-labs/k-crypto-aead@main";
```

[实际接口](crypto_aead.k) · [端到端调用示例](tests/e2e.k) · [有限域验证与反例](verification/README.md)

```sh
k run tests/e2e.k
k run verification/model.k
```

验证域为cryptography 51.0.1 固定向量及 19 字节密文和标签的所有单比特翻转。 [原始设计](DESIGN.md)、[接口提案](API.md)与[验收规划](ACCEPTANCE.md)用于追踪后续工作，未覆盖的能力不计为已实现。
