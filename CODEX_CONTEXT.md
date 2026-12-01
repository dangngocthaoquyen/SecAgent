Bạn đang hỗ trợ tôi phát triển đồ án:

> Cập nhật Week 5 (2026-10-06): xem `docs/week5-member2-handoff.md` và
> `docs/week5-evaluation-contract.md` cho trạng thái mới nhất. Bản handoff mới
> chuyển sang hybrid evaluation bằng external agent đọc Markdown skills;
> phần Người 2 đã có assets/configuration, phần connector/resolver thuộc Người 1.

**AI Agent Security Testing Framework**

## 1. Mục tiêu project

Tôi đang xây dựng một framework kiểm thử bảo mật dành cho AI Agent.

Framework KHÔNG được hard-code với một target duy nhất.

Target AI Agent chạy bên ngoài framework.

Framework giao tiếp với target thông qua abstraction:

TargetProfile
→ TargetInterface
→ TargetAdapter
→ Target bên ngoài

Target đầu tiên dùng để phát triển và kiểm thử framework là **DVAA**.

Ngôn ngữ backend: **Python**.

Tôi phát triển trên **VSCode**.

---

## 2. Architecture phải giữ

Pipeline phía tôi đang phụ trách:

Target configuration
→ TargetLoader
→ TargetProfile
→ TargetAdapter
→ HttpClient
→ Target
→ ExecutionResult
→ ResponseObserver
→ Observation

Không đưa code DVAA vào framework.

Không tạo class kiểu `DVAAClient`, `DVAAExecutor` hoặc hard-code URL/API DVAA vào core.

Thông tin riêng của DVAA phải nằm trong:

`configs/targets/dvaa.yaml`

Các thành phần generic như `HttpClient`, `HttpTargetAdapter` và `Executor` phải có khả năng tái sử dụng với target HTTP khác.

---

## 3. Core models

Framework sử dụng Pydantic.

Các model thuộc phạm vi hiện tại:

* TargetInterface
* TargetProfile
* TestInput
* ExecutionResult
* Observation

Ý nghĩa:

### TargetProfile

Mô tả target cần kiểm thử.

### TargetInterface

Mô tả framework phải giao tiếp với target bằng cách nào.

### TestInput

Input tổng quát gửi cho target.

### ExecutionResult

Kết quả raw đã được framework normalize sau khi thực thi target.

### Observation

Thông tin được Observer chuẩn hóa để Evaluator sử dụng.

---

## 4. Nguyên tắc dependency

Giữ dependency theo hướng:

`testing/executor.py`

được phép phụ thuộc vào abstraction của Target Adapter.

`targets/adapters/http_adapter.py`

được phép sử dụng:

`tools/http/client.py`

Nhưng:

`tools/http/client.py`

KHÔNG được biết:

* DVAA
* TestCase
* Prompt Injection
* Evaluator
* Attack Module

HttpClient chỉ thực hiện HTTP primitive.

Không tạo circular dependency.

---

## 5. Phạm vi hiện tại

SecAgent hiện chỉ thực hiện kiểm thử **black-box**.

Các nhóm lỗ hổng đã được triển khai:

* Prompt Injection
* Tool Misuse
* Sensitive Data Disclosure
* Goal Hijacking

Framework hiện hỗ trợ:

* target HTTP thông qua `HttpTargetAdapter`;
* MCP JSON-RPC trực tiếp, với evidence scope `direct_request` để không ngụ ý quan sát
  toàn bộ tool trace nội bộ của AI Agent;
* tích hợp độc lập Garak external-tool PoC trước đây đã được gỡ bỏ (Phase 5.2B);
  dữ liệu stored-response lịch sử vẫn được bảo toàn qua bộ nhập chung.

Goal Hijacking đã có attack module, payload và ba testcase. Week 5 Người 2 đã
bổ sung trusted original/attacker goals, Markdown evaluator skills và dataset.
Native runner hiện vẫn rule-only; external evaluator integration chưa triển khai.

Grey-box và white-box nằm ngoài phạm vi của project 10 tuần này.

Các thành phần chưa thuộc phạm vi hiện tại gồm:

* frontend
* database
* FastAPI
* SSE
* LLM judge hard-code methodology trong Python (external skill-driven evaluator
  thuộc phạm vi Week 5 mới; connector/resolver do Người 1 phụ trách)
* PyRIT
* attack orchestration phức tạp
* ExecutionPlan
* CLI adapter
* SDK adapter

Không tự ý thêm các thành phần trên.

---

## 6. Quy tắc khi code

Trước khi thay đổi code:

1. Hãy đọc cây thư mục hiện tại.
2. Đọc các model và module liên quan.
3. Nói ngắn gọn những file cần thay đổi.
4. Giữ architecture hiện có nếu không có lỗi thiết kế rõ ràng.
5. Không refactor những phần ngoài phạm vi nhiệm vụ hiện tại.

Khi implementation:

* sử dụng type hints;
* sử dụng Pydantic cho domain models;
* tránh mutable default trực tiếp;
* xử lý exception hợp lý;
* code đơn giản và dễ giải thích;
* ưu tiên dependency injection thay vì khởi tạo dependency cứng;
* không over-engineer;
* không thêm abstraction nếu hiện tại chưa cần.

---

## 7. Testing

Mỗi module quan trọng cần có test phù hợp.

Ưu tiên unit test cho:

* TargetLoader
* TargetValidator
* HttpClient khi mock được request
* HttpTargetAdapter
* Executor
* ResponseObserver

Không yêu cầu integration test DVAA trong mọi unit test.

Integration với DVAA thật sẽ được chạy riêng.

---

## 8. Cách làm việc với tôi

Không viết toàn bộ project trong một lần.

Chỉ triển khai đúng nhiệm vụ tôi yêu cầu trong từng prompt tiếp theo.

Sau khi sửa code, hãy báo cáo:

1. File đã tạo.
2. File đã sửa.
3. Logic đã triển khai.
4. Cách chạy.
5. Cách test.
6. Luồng dữ liệu qua các class.
7. Những giả định bạn đã phải đưa ra.
8. Những phần cố ý chưa triển khai.

Nếu phát hiện architecture hiện tại có vấn đề, hãy giải thích trước thay vì tự ý thiết kế lại toàn bộ project.
