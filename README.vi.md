# agent-config-audit

**[English](README.md)**

Công cụ kiểm toán bảo mật **cấu hình AI agent và máy chủ MCP** (Model Context Protocol): chạy hoàn toàn offline,
không cần thư viện ngoài. Nó đọc các file JSON dùng để gắn công cụ vào Claude, Cursor, VS Code, Windsurf, Gemini CLI…
và báo những lỗi biến trợ lý lập trình thành đường tấn công:

- khoá API, token ghi thẳng vào `.mcp.json` rồi bị commit lên git;
- `npx -y some-server` / `uvx some-server` / `docker run image` tự chạy **bản mới nhất** mỗi lần mở trình soạn
  thảo (rủi ro chuỗi cung ứng);
- máy chủ MCP từ xa kết nối qua `http://` không mã hoá;
- mật khẩu, token nằm ngay trong URL (`?token=...`, `user:pass@host`).

Không gọi mạng, không gửi dữ liệu đi đâu, không dùng LLM: cùng đầu vào luôn ra cùng kết quả, nên dùng được làm
cổng chặn trong CI.

> Trạng thái: **v0.1 (alpha)**. Mã quy tắc có thể còn đổi trước bản 1.0.

## Vì sao cần

File cấu hình MCP nhỏ nhưng ảnh hưởng lớn. Mỗi dòng quyết định chương trình nào chạy trên máy lập trình viên, với
tham số, khoá và quyền mạng nào. Chúng hay được chép từ README, chia sẻ trong nhóm và commit vào repo, nên rất dễ lộ
khoá và dùng gói không ghim phiên bản. Công cụ quét bí mật thông thường không biết chuỗi nào trong các file này sẽ
**được thực thi**; công cụ này biết.

## Cài đặt

Python 3.9+ trên Windows, macOS hoặc Linux. Không có thư viện phụ thuộc.

```bash
pip install git+https://github.com/Gynzrt/agent-config-audit
```

Hoặc chạy thẳng từ mã nguồn: `PYTHONPATH=src python -m agent_config_audit`.

## Cách dùng

```bash
agent-config-audit                      # quét repo hiện tại
agent-config-audit duong/dan/du-an      # quét một thư mục (tự tìm .mcp.json, .cursor/mcp.json, .vscode/mcp.json...)
agent-config-audit --user               # quét thêm cấu hình riêng của bạn (Claude Desktop, Claude Code, Cursor...)
agent-config-audit --format json -o report.json
agent-config-audit --fail-on medium     # thoát mã 1 nếu có lỗi từ mức medium (mặc định: high)
agent-config-audit --list-rules
```

Mã thoát: `0` không có lỗi từ mức `--fail-on`, `1` có lỗi, `2` sai cách dùng hoặc không đọc được file.

## Ví dụ

Quét [`examples/insecure-project`](examples/insecure-project/.mcp.json) (đầu ra thật, rút gọn):

```text
$ agent-config-audit examples/insecure-project
HIGH  ACA102  examples/insecure-project/.mcp.json:15
    env 'ANALYTICS_API_KEY' of server 'analytics' contains a literal secret.
    evidence: env ANALYTICS_API_KEY=demo...(28 chars)
...
MEDIUM  ACA201  examples/insecure-project/.mcp.json:5
    Server 'filesystem' runs npm package '@modelcontextprotocol/server-filesystem' with no version; every launch may execute a different release.
...
Scanned 1 file(s), 4 server(s): 3 high, 3 medium.
```

Bản đã sửa, [`examples/safe-project.mcp.json`](examples/safe-project.mcp.json), không có lỗi nào.
Khoá bí mật **luôn bị che** trong mọi định dạng đầu ra.

## Các quy tắc

| Mã | Mức | Bắt lỗi gì |
|---|---|---|
| ACA101 | critical | Giá trị trùng định dạng khoá thật của nhà cung cấp (Anthropic, OpenAI, GitHub, AWS, Google, Slack, Stripe, Hugging Face, khoá riêng, JWT) |
| ACA102 | high | Biến môi trường / header có tên kiểu *bí mật* nhưng chứa giá trị thật thay vì `${env:VAR}`, `$VAR`, `%VAR%`, `${input:id}`, `op://...` |
| ACA201 | medium | `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run` gọi gói không ghim phiên bản chính xác |
| ACA202 | medium / low | `docker`/`podman run` image không ghim digest (`latest` hoặc không tag = medium, tag khác = low) |
| ACA301 | high | Máy chủ từ xa qua `http://` hoặc `ws://` (địa chỉ nội bộ máy được bỏ qua) |
| ACA302 | high | Mật khẩu hoặc tham số bí mật nằm trong URL máy chủ |

## Dùng trong CI

```yaml
- run: pip install git+https://github.com/Gynzrt/agent-config-audit
- run: agent-config-audit --fail-on high
```

## Công cụ liên quan

[mcp-scan](https://github.com/invariantlabs-ai/mcp-scan) và [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner)
của Cisco kiểm tra máy chủ *đang chạy* và mô tả công cụ, một phần dùng phân tích từ xa hoặc LLM.
agent-config-audit bổ sung cho chúng: là công cụ kiểm tra tĩnh chính các file cấu hình, chạy offline hoàn toàn và
được thiết kế để chặn cấu hình xấu trước khi được merge.

## Bảo mật

Phát hiện lỗ hổng trong chính công cụ này? Xem [SECURITY.md](SECURITY.md), đừng mở issue công khai.

## Giấy phép

MIT — xem [LICENSE](LICENSE).
