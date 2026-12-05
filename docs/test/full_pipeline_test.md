# Báo cáo thống kê phiên thực thi full pipeline trên toàn bộ dataset CIC-IDS-2017

## 1. Tổng quan phiên thực thi

Toàn bộ **5 tệp PCAP** của bộ dữ liệu **CIC-IDS-2017** (`Monday-WorkingHours.pcap` đến `Friday-WorkingHours.pcap`) đã được bóc tách, chuẩn hóa, làm giàu đặc trưng và lưu trữ **thành công 100%** xuyên suốt cả 3 tầng **Bronze $\rightarrow$ Silver $\rightarrow$ Gold** với tổng cộng **2.119.182 luồng mạng (flows)**.

* **Thời gian vận hành:** Bắt đầu lúc `16:10:41` và hoàn tất nạp dữ liệu ngày cuối cùng lúc ~`17:00:30` ngày `05/12/2026` (tổng thời gian xử lý ~**49 phút 50 giây**).
* **Trạng thái hạ tầng Docker:** Toàn bộ 5 dịch vụ nền (`nids-postgres`, `nids-minio`, `nids-iceberg-rest`, `nids-trino`, `nids-superset`) đều đạt trạng thái `Healthy` / `Running` trước khi khởi chạy Spark.
* **Tình trạng toàn vẹn dữ liệu:** Cả 5 lô dữ liệu đều đã ghi nhận đầy đủ bản ghi đối soát vào `iceberg.bronze.ingestion_manifest` và `iceberg.bronze.pipeline_lineage`. Ngoại lệ `UnsupportedFileSystemException: No FileSystem for scheme "s3"` chỉ phát sinh ở bước bảo trì tùy chọn `--maintain` (`remove_orphan_files`) sau khi toàn bộ dữ liệu và sổ cái Lineage của ngày Thứ Sáu đã commit xong, không ảnh hưởng tới dữ liệu đã nạp.

---

## 2. Bảng thống kê chi tiết theo từng lô dữ liệu (Batch Metrics)

| Ngày thu thập (`capture_source`) | Batch ID | Chế độ ghi Iceberg | Mốc bắt đầu $\rightarrow$ Xong Silver | Số lượng Flows | Tỷ trọng | Silver Snapshot ID |
| :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| `Monday-WorkingHours` | `1eb19b95` | `overwrite` (`--force`) | `16:10:41` $\rightarrow$ `16:18:17` (~7m 36s) | 375.412 | 17,71% | `5465691771182859204` |
| `Tuesday-WorkingHours` | `e9852563` | `append` | `16:20:37` $\rightarrow$ `16:28:04` (~7m 27s) | 323.325 | 15,26% | `5795942457431406657` |
| `Wednesday-WorkingHours` | `2d098693` | `append` | `16:30:06` $\rightarrow$ `16:39:58` (~9m 52s) | 509.349 | 24,04% | `103812869213433969` |
| `Thursday-WorkingHours` | `cea4e0d9` | `append` | `16:42:37` $\rightarrow$ `16:48:37` (~6m 00s) | 363.760 | 17,17% | `225125464970467871` |
| `Friday-WorkingHours` | `f5b7a84c` | `append` | `16:50:38` $\rightarrow$ `16:57:54` (~7m 16s) | 547.336 | 25,83% | `881925185805375408` |
| **Tổng cộng (5 ngày)** | **5 batches** | **1 Overwrite + 4 Append** | **~49 phút 50 giây (End-to-End)** | **2.119.182** | **100,00%** | **5 snapshots hợp lệ** |

---

## 3. Phân tích hiệu năng & Hành vi hệ thống

1. **Thông lượng xử lý tổng thể:** Toàn bộ chuỗi xử lý (Zeek bóc tách gói tin thô, nén Gzip đẩy lên MinIO, Spark hợp nhất 16 luồng log, tính đặc trưng cửa sổ trượt 60 giây, xây dựng Star Schema và ghi đồng thời ra Local Parquet + Iceberg) đạt tốc độ trung bình **~708 flows/giây** (~42.500 flows/phút).
2. **Mức độ bao phủ luồng log Zeek:** Ở cả 5 ngày, Zeek đều bóc tách được **14/16 luồng log** có dữ liệu thực tế (tổng cộng **70 tệp `.log.gz`** lưu trữ trên MinIO); 2 luồng không phát sinh sự kiện trong tập PCAP được tự động khởi tạo DataFrame rỗng đúng schema ở tầng Silver mà không làm gián đoạn luồng chạy.
3. **Tính bất biến (Append-Only) tầng Bronze:** Phiên `Monday-WorkingHours` chạy kèm cờ `--force` đã tự động gắn hậu tố định danh lô (`Monday-WorkingHours__1eb19b95`) trên đường dẫn MinIO để bảo toàn bản lưu trữ cũ, trong khi 4 ngày còn lại lưu theo tên gốc chuẩn.
4. **Quản lý bộ nhớ trên ngày tải cao nhất (`Friday-WorkingHours`):** Với **547.336 flows** (chiếm 25,83% tổng lưu lượng), bước tính đặc trưng cửa sổ trượt ở `Gold - Feature Store` ghi nhận 2 cảnh báo tràn trang nhớ tạm (`TaskMemoryManager: Failed to allocate a page (33554416 bytes)`), nhưng Spark đã tự động đẩy dữ liệu tạm ra đĩa (disk spill) và hoàn tất commit an toàn.

---

## 4. Trạng thái dữ liệu hiện tại trên các tầng Lakehouse

* **Tầng Bronze (`s3a://warehouse/bronze/zeek/year=2026/month=12/day=05/`):**
  * Lưu trữ 5 thư mục gói log Gzip (`70` tệp `.log.gz`).
  * Bảng `iceberg.bronze.ingestion_manifest` và `iceberg.bronze.pipeline_lineage` lưu trữ đầy đủ 5 bản ghi đối soát kèm `snapshot_id` của tầng Silver.
* **Tầng Silver (`iceberg.silver.unified_flows`):**
  * Chứa đủ **2.119.182 dòng**, phân vùng theo `capture_source` (`5` phân vùng), kèm 5 tệp `.parquet` sao lưu cục bộ tại `data/lakehouse/silver/<day>/unified_flows.parquet`.
* **Tầng Gold — Feature Store:**
  * `iceberg.gold.flow_features`: **2.119.182 dòng** đặc trưng mức luồng phục vụ huấn luyện và suy luận mô hình ML.
  * `iceberg.gold.window_metrics`: Toàn bộ các cửa sổ thống kê 1 phút theo IP nguồn của 5 ngày.
* **Tầng Gold — Star Schema Data Model:**
  * `iceberg.gold.fact_flows`: **2.119.182 dòng** sự kiện luồng mạng phân vùng theo `(capture_source, traffic_direction)`.
  * 4 bảng chiều (`dim_time`, `dim_host`, `dim_port`, `dim_protocol`): Đã được hợp nhất và khử trùng lặp khóa chính (`unionByName` + `dropDuplicates`) xuyên suốt cả 5 ngày.

---

## 5. Xử lý sự cố bảo trì `No FileSystem for scheme "s3"`

* **Nguyên nhân:** Khi gọi thủ tục `iceberg.system.remove_orphan_files` trong `src/utils/lakehouse_maintenance.py`, Iceberg REST Catalog trả về đường dẫn tệp theo chuẩn `s3://warehouse/...`, trong khi `SparkSession` mới chỉ cấu hình lớp triển khai cho `fs.s3a.impl` mà chưa ánh xạ `fs.s3.impl`.
* **Giải pháp:** Bổ sung `.config("spark.hadoop.fs.s3.impl", "org.apache.hadoop.fs.s3a.S3AFileSystem")` vào `src/utils/spark_session.py`, sau đó chạy bù riêng lệnh bảo trì:
  ```bash
  python3 -m src.utils.lakehouse_maintenance
  ```