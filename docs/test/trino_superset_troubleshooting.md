# Nhật ký xử lý lỗi khi config Trino và Superset

Tài liệu tổng hợp toàn bộ các sự cố phát sinh trong quá trình kiểm thử chất lượng dữ liệu tầng Gold, tối ưu truy vấn trên Trino và trực quan hóa trên Apache Superset cho bộ dữ liệu **CIC-IDS2017** (`2,119,182` luồng mạng), kèm nguyên nhân gốc rễ và giải pháp khắc phục triệt để.

---

## 1. Lỗi chất lượng dữ liệu ở tầng Gold

| Vấn đề | Nguyên nhân gốc rễ | Giải pháp khắc phục |
| :--- | :--- | :--- |
| **759 luồng ICMP bị gán sai dịch vụ**<br>(`icmp_misclassified_service_cnt = 759` trong `06_gold_business_dq_rules.sql`) | Zeek lưu mã *ICMP Type/Code* vào cột cổng (`orig_p`, `resp_p`). Trong `modeling.py`, cổng `135` bị gán nhầm thành `DCE/RPC Endpoint Mapper` và 12 mã cổng ICMP khác (như `0`) rơi xuống nhánh `Registered / Custom Service`. Ngoài ra, `save_gold_data_model()` giữ lại các khóa cũ của `dim_port`. | 1. Thêm nhánh `.when(F.col("proto").isin("icmp", "icmpv6"), "ICMP Control Message")` lên trước các điều kiện kiểm tra cổng và giới hạn cổng `135` chỉ áp dụng cho `tcp`/`udp` trong `modeling.py`.<br>2. Chuẩn hóa `lower(trim(proto))` và dùng `.writeTo("iceberg.gold.dim_port").createOrReplace()` để ghi đè hoàn toàn bảng chiều. |
| **Lưu lượng IPv6/IPv4 nội bộ bị gán nhãn `external`**<br>(`traffic_direction = 'external'`) | Hàm `build_fact_flows()` ban đầu chỉ kiểm tra dải Private IPv4 và tiền tố `fe80:`, bỏ sót IPv6 Multicast (`ff02::...`), Loopback (`::1`, `127.0.0.1`), APIPA (`169.254.x.x`) và địa chỉ chưa gán (`::`, `0.0.0.0`). | Khai báo `LOCAL_LINK_UNSPEC_REGEX = r"^(fe80:\|169\.254\.\|0\.0\.0\.0$\Vert{}::$)"`, gộp chung với `PRIVATE_IP_REGEX`, `LOOPBACK_IP_REGEX`, `MULTICAST_IP_REGEX` vào `local_scope_regex` trong `modeling.py` và tái tạo lại tầng Gold từ `silver.unified_flows`. |
| **Mất cột phân vùng `capture_source` khi rebuild riêng tầng Gold** | Cột `capture_source` trước đó được thêm động ở `batch_pipeline.py` nên chưa có tên trong danh sách `FACT_FLOWS_COLUMNS` của `modeling.py`. | Bổ sung `"capture_source"` vào cuối danh sách `FACT_FLOWS_COLUMNS` để lệnh rebuild trực tiếp từ Silver giữ nguyên đầy đủ 15 phân vùng. |

---

## 2. Tối ưu hiệu năng truy vấn trên Trino

| Vấn đề | Nguyên nhân gốc rễ | Giải pháp khắc phục |
| :--- | :--- | :--- |
| **Truy vấn `03_top_talkers_subnets.sql` chậm và tiêu tốn nhiều CPU/RAM** | Gọi `regexp_replace` 2 lần trên 2,12 triệu dòng (`4,24` triệu lần chạy máy trạng thái Regex) kết hợp trần cứng `cpus: "2.0"` trên container Trino. | Thay `regexp_replace` bằng hàm tách chuỗi Zero-copy `split_part` + `strpos`, đồng thời nâng trần `cpus: "4.0"` kèm `cpu_shares: 512` trong `deploy/docker-compose.yml` để Trino bung tối đa CPU khi Spark nghỉ và tự nhường tài nguyên (tỷ lệ `1:2`) khi Spark chạy batch. |

---

## 3. Lỗi khởi động container Trino

| Vấn đề | Nguyên nhân gốc rễ | Giải pháp khắc phục |
| :--- | :--- | :--- |
| **`SERVER_STARTING_UP` / `Issue 1011`**<br>`Trino server is still initializing` | Superset tự động gửi truy vấn `SHOW CATALOGS` ngay trong ~35–40 giây đầu tiên sau khi bật `nids-trino`, lúc JVM chưa nạp xong catalog `iceberg`. | Đợi container đạt trạng thái `healthy` (`docker ps` hoặc log xuất hiện `======== SERVER STARTED ========`) rồi mới nhấn `F5` tải lại giao diện Superset. |
| **Container Trino sập lặp liên tục (`RestartCount=25`)**<br>`CreationException` / `Unsupported class file major version 66` | Bật bộ đệm cục bộ Alluxio (`fs.cache.enabled=true`) trên Trino 457 (chạy JVM 22) gây xung đột thư viện bytecode ASM khi khởi tạo `StaticCatalogManager`. | Xóa bỏ cấu hình `fs.cache.*` trong `deploy/trino/catalog/iceberg.properties`; tận dụng sẵn Linux OS Page Cache của MinIO và `iceberg.metadata-cache.enabled=true`. |
| **Container Trino không nạp được catalog (`RestartCount=4`)** | Tệp `deploy/trino/catalog/iceberg.properties` bị dính chuỗi lệnh dán nhầm ở dòng 1 và bị thiếu dòng khóa bí mật `s3.aws-secret-key`. | Ghi đè lại tệp `iceberg.properties` sạch với đầy đủ `connector.name=iceberg`, `s3.aws-access-key`, `s3.aws-secret-key` từ `deploy/.env` và chạy `docker compose up -d --force-recreate trino`. |

---

## 4. Lỗi vận hành trên Apache Superset & Bảo trì Apache Iceberg

| Vấn đề | Nguyên nhân gốc rễ | Giải pháp khắc phục |
| :--- | :--- | :--- |
| **Biểu đồ Superset hiển thị `No data` dù bảng có đủ `2,119,182` dòng** | Dữ liệu CIC-IDS2017 thuộc khoảng thời gian `03/07/2017 – 07/07/2017`, trong khi Superset mặc định áp bộ lọc thời gian gần đây (*Last week*). | Tích chọn **Is temporal** cho cột thời gian (`minute_ts` / `event_time`) trong từng Virtual Dataset và bắt buộc đổi **Time Range** của mọi biểu đồ sang **`No filter`**. |
| **SQL Lab trả về số liệu cũ sau khi đã cập nhật bảng Iceberg** | Superset lưu kết quả vào *Results Cache* theo nguyên văn chuỗi SQL; nếu chạy lại câu lệnh giống hệt ký tự cũ, hệ thống không gửi truy vấn mới xuống Trino. | Thêm một dòng chú thích mới ở đầu câu truy vấn (ví dụ `-- dq_verify_clean`) để ép SQL Lab thực thi truy vấn mới trực tiếp trên Trino. |
| **`Unable to parse SQL` tại dòng 15 (`Error parsing near 'Mở'`)** | Dán nhầm đoạn văn bản hướng dẫn tiếng Việt vào giữa biểu thức `SUM(CASE WHEN f.duration ...)` trong khung soạn thảo SQL Lab. | Chọn toàn bộ (`Ctrl + A`), xóa sạch khung soạn thảo và dán lại đúng mã SQL thuần túy. |
| **`IllegalArgumentException`**<br>`Cannot remove orphan files with an interval less than 24 hours` | Truyền `--older-than-hours 1` vào `lakehouse_maintenance.py` vi phạm ngưỡng bảo vệ tối thiểu 24 giờ của thủ tục `iceberg.system.remove_orphan_files`. | Tách riêng `snapshot_cutoff_ts` (dùng `--older-than-hours`) và `orphan_cutoff_ts` (luôn ép tối thiểu `max(older_than_hours, 24)` giờ) trong `src/utils/lakehouse_maintenance.py`. |

---

## 5. Kết quả xác minh sau khi khắc phục

* **Đối chiếu liên tầng (`05_silver_gold_reconciliation.sql`):**
  * `row_count`: `2,119,182` dòng (khớp 100% giữa `silver.unified_flows` và `gold.fact_flows`).
  * `approx_distinct_uids` (sai số chuẩn `0.0040625`): `2,115,786` (khớp tuyệt đối giữa hai tầng).
  * `sum_orig_bytes`: `1,120,461,319,130` bytes | `sum_resp_bytes`: `50,520,932,025` bytes.
* **Kiểm tra quy tắc nghiệp vụ tầng Gold (`06_gold_business_dq_rules.sql`):**
  * Toàn bộ 6 nhóm kiểm tra khóa ngoại (`orphan_*_fk_cnt`), 3 nhóm kiểm tra số học (`invalid_*`, `negative_metric_cnt`) và 2 quy tắc phân loại (`icmp_misclassified_service_cnt`, `ipv6_local_marked_external_cnt`) đều đạt **`0` lỗi**.