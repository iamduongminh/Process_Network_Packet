# Tài liệu Đặc tả Schema Hệ thống NIDS Lakehouse (Bronze $\rightarrow$ Silver $\rightarrow$ Gold)

Tài liệu này mô tả chi tiết cấu trúc dữ liệu của toàn bộ các bảng Apache Iceberg (được quản lý qua PostgreSQL REST Catalog và lưu trữ định dạng Parquet/ZSTD trên MinIO) xuyên suốt 3 tầng kiến trúc Medallion của hệ thống phát hiện xâm nhập mạng (NIDS).

---

## Tổng quan kiến trúc các bảng

| Tầng | Namespace | Tên bảng | Loại bảng / Vai trò | Partition Key |
| :--- | :--- | :--- | :--- | :--- |
| **Bronze** | `iceberg.bronze` | `ingestion_manifest` | Sổ cái quản trị lô nạp dữ liệu & chống trùng lặp SHA-256 | `ingest_date` |
| **Bronze** | `iceberg.bronze` | `pipeline_lineage` | Sổ cái truy vết nguồn gốc dữ liệu liên tầng (End-to-End Lineage) | `ingest_date` |
| **Silver** | `iceberg.silver` | `unified_flows` | Bảng luồng mạng hợp nhất (16 luồng Zeek đã làm sạch & làm giàu) | `capture_source` |
| **Gold (ML)** | `iceberg.gold` | `flow_features` | Feature Store cấp độ luồng mạng (Flow-level ML Features) | `capture_source` |
| **Gold (ML)** | `iceberg.gold` | `window_metrics` | Feature Store tổng hợp theo cửa sổ thời gian 1 phút & IP nguồn | `capture_source` |
| **Gold (BI)** | `iceberg.gold` | `fact_flows` | Bảng sự kiện trung tâm (Star Schema Fact Table) | `capture_source`, `traffic_direction` |
| **Gold (BI)** | `iceberg.gold` | `dim_time` | Bảng chiều thời gian (mức độ hạt: phút) | — |
| **Gold (BI)** | `iceberg.gold` | `dim_host` | Bảng chiều thiết bị mạng / địa chỉ IP (Role-Playing) | — |
| **Gold (BI)** | `iceberg.gold` | `dim_port` | Bảng chiều cổng giao vận & dịch vụ phổ biến (Role-Playing) | — |
| **Gold (BI)** | `iceberg.gold` | `dim_protocol` | Bảng chiều giao thức mạng & phân tầng OSI | — |

---

## 1. Tầng Bronze (`iceberg.bronze`)

Dữ liệu gói tin thô (`.pcap` / `.pcapng`) sau khi qua `zeek_filter.zeek` (16 luồng JSON: 9 Core + 7 Enterprise) được nén Gzip và lưu trữ Append-Only trên MinIO tại đường dẫn `s3a://warehouse/bronze/zeek/year=YYYY/month=MM/day=DD/<pcap_stem>/`. Trạng thái và siêu dữ liệu của từng batch được quản lý bởi 2 bảng Iceberg sau:

### 1.1. Bảng `iceberg.bronze.ingestion_manifest`
* **Mục đích:** Kiểm soát tính toàn vẹn dữ liệu đầu vào, phát hiện nạp trùng lặp qua mã băm `pcap_sha256`, lưu trạng thái kiểm định (`SUCCESS` / `QUARANTINED`) và mã băm kịch bản lọc Zeek.
* **Partition:** `ingest_date`

| STT | Tên cột | Kiểu dữ liệu | Nullable | Mô tả |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `batch_id` | `STRING` | `FALSE` | Mã định danh duy nhất (UUIDv4) của phiên nạp dữ liệu |
| 2 | `pcap_sha256` | `STRING` | `FALSE` | Mã băm SHA-256 của tệp PCAP đầu vào (dùng chống nạp trùng lặp) |
| 3 | `source_file` | `STRING` | `FALSE` | Tên tệp PCAP gốc (ví dụ: `Monday-WorkingHours.pcap`) |
| 4 | `pcap_stem` | `STRING` | `FALSE` | Tên tệp đã loại bỏ phần mở rộng (ví dụ: `Monday-WorkingHours`) |
| 5 | `file_size_bytes` | `BIGINT` | `FALSE` | Dung lượng tệp PCAP gốc tính bằng byte |
| 6 | `ingested_at` | `TIMESTAMP` | `FALSE` | Dấu thời gian (UTC) hoàn tất đẩy dữ liệu lên MinIO |
| 7 | `ingest_date` | `STRING` | `FALSE` | Ngày nạp dữ liệu (`YYYY-MM-DD`) — **Partition Key** |
| 8 | `bronze_s3_uri` | `STRING` | `FALSE` | Đường dẫn lưu trữ Gzip log trên MinIO (`s3a://...`) hoặc khu cách ly |
| 9 | `zeek_filter_sha256` | `STRING` | `FALSE` | Mã băm SHA-256 của tệp cấu hình `zeek_filter.zeek` tại thời điểm chạy |
| 10 | `pipeline_version` | `STRING` | `FALSE` | Git commit hash ngắn của mã nguồn pipeline |
| 11 | `log_summary_json` | `STRING` | `FALSE` | Chuỗi JSON thống kê số bản ghi của từng tệp `.log` trong batch |
| 12 | `status` | `STRING` | `FALSE` | Trạng thái kiểm định chất lượng (`SUCCESS` hoặc `QUARANTINED`) |
| 13 | `error_message` | `STRING` | `TRUE` | Thông báo chi tiết lỗi nếu batch bị đưa vào khu cách ly (`QUARANTINED`) |
| 14 | `source_tool` | `STRING` | `TRUE` | Công cụ trích xuất gói tin (`zeek`) |
| 15 | `schema_profile` | `STRING` | `TRUE` | Định dạng gói tin đầu vào (`pcap` hoặc `pcapng`) |

### 1.2. Bảng `iceberg.bronze.pipeline_lineage`
* **Mục đích:** Sổ cái truy vết dòng chảy dữ liệu đầu cuối (End-to-End Lineage), liên kết `batch_id` với `silver_snapshot_id` (Iceberg Time Travel) và số lượng bản ghi ở từng bảng Gold.
* **Partition:** `ingest_date`

| STT | Tên cột | Kiểu dữ liệu | Nullable | Mô tả |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `batch_id` | `STRING` | `FALSE` | Mã định danh batch liên kết với `ingestion_manifest` |
| 2 | `capture_source` | `STRING` | `FALSE` | Nguồn thu thập dữ liệu (`pcap_stem`) |
| 3 | `source_tool` | `STRING` | `FALSE` | Công cụ phân tích mạng (`zeek`) |
| 4 | `schema_profile` | `STRING` | `FALSE` | Định dạng gói tin (`pcap` / `pcapng`) |
| 5 | `pipeline_version` | `STRING` | `FALSE` | Phiên bản mã nguồn pipeline (Git commit hash) |
| 6 | `data_model_version` | `STRING` | `FALSE` | Phiên bản lược đồ mô hình dữ liệu Gold (mặc định: `dm_v1.0`) |
| 7 | `silver_snapshot_id` | `BIGINT` | `TRUE` | ID của Iceberg Snapshot trên bảng `silver.unified_flows` |
| 8 | `silver_records` | `BIGINT` | `FALSE` | Tổng số bản ghi luồng mạng ghi vào tầng Silver |
| 9 | `gold_flow_features_records` | `BIGINT` | `FALSE` | Tổng số bản ghi ghi vào `gold.flow_features` |
| 10 | `gold_window_metrics_records` | `BIGINT` | `FALSE` | Tổng số bản ghi ghi vào `gold.window_metrics` |
| 11 | `gold_fact_records_json` | `STRING` | `FALSE` | Chuỗi JSON thống kê số dòng ghi vào bảng Fact (`fact_flows`) |
| 12 | `gold_dim_records_json` | `STRING` | `FALSE` | Chuỗi JSON thống kê số dòng của 4 bảng Dimension |
| 13 | `completed_at` | `TIMESTAMP` | `FALSE` | Thời điểm hoàn tất toàn bộ pipeline (UTC) |
| 14 | `ingest_date` | `STRING` | `FALSE` | Ngày thực thi (`YYYY-MM-DD`) — **Partition Key** |
| 15 | `duration_seconds` | `DOUBLE` | `FALSE` | Tổng thời gian thực thi toàn bộ pipeline (giây) |

---

## 2. Tầng Silver (`iceberg.silver`)

### 2.1. Bảng `iceberg.silver.unified_flows`
* **Mục đích:** Bảng dữ liệu chuẩn hóa trung tâm (Single Source of Truth), hợp nhất **16 luồng log Zeek** (`conn`, `flow_stats`, `dns`, `http`, `ssl`, `files`, `weird`, `ftp`, `ssh`, `smb_files`, `smb_mapping`, `dce_rpc`, `kerberos`, `ntlm`, `ldap`, `ldap_search`) theo khóa phiên kết nối `uid`.
* **Số lượng cột:** `77` cột | **Partition:** `capture_source`

#### Nhóm A — Định danh phiên & thông tin kết nối cơ bản (16 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `event_time` | `TIMESTAMP` | Dấu thời gian khởi tạo phiên kết nối (chuyển đổi từ `ts`) |
| `uid` | `STRING` | Mã định danh duy nhất của phiên kết nối do Zeek sinh ra (**Entity Key**) |
| `orig_h` | `STRING` | Địa chỉ IP nguồn khởi tạo kết nối (`id.orig_h`) |
| `resp_h` | `STRING` | Địa chỉ IP đích nhận kết nối (`id.resp_h`) |
| `orig_p` | `INT` | Cổng nguồn (`id.orig_p`) |
| `resp_p` | `INT` | Cổng đích (`id.resp_p`) |
| `proto` | `STRING` | Giao thức tầng giao vận (`tcp`, `udp`, `icmp`) |
| `service` | `STRING` | Giao thức ứng dụng được Zeek nhận diện (`http`, `ssl`, `dns`, `ssh`, `unknown`...) |
| `duration` | `DOUBLE` | Thời lượng phiên kết nối tính bằng giây (đã làm sạch giá trị âm/null) |
| `orig_bytes` | `BIGINT` | Tổng số byte payload từ nguồn gửi tới đích |
| `resp_bytes` | `BIGINT` | Tổng số byte payload từ đích phản hồi về nguồn |
| `orig_pkts` | `BIGINT` | Tổng số gói tin gửi từ nguồn tới đích |
| `resp_pkts` | `BIGINT` | Tổng số gói tin phản hồi từ đích về nguồn |
| `missed_bytes` | `BIGINT` | Số byte bị thất thoát/bỏ lỡ trong quá trình bắt gói |
| `conn_state` | `STRING` | Trạng thái kết nối Zeek (`SF`, `S0`, `REJ`, `RSTO`, `RSTR`, `SH`...) |
| `is_conn_failed` | `INT` | Cờ đánh dấu kết nối thất bại/bị từ chối (`1` nếu `conn_state` thuộc nhóm lỗi, ngược lại `0`) |

#### Nhóm B — Đặc trưng suy diễn tầng L4 & đếm cờ TCP từ `history` (12 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `fwd_pkt_len_mean` | `DOUBLE` | Kích thước trung bình gói tin chiều đi (`orig_bytes / orig_pkts`) |
| `bwd_pkt_len_mean` | `DOUBLE` | Kích thước trung bình gói tin chiều về (`resp_bytes / resp_pkts`) |
| `down_up_ratio` | `DOUBLE` | Tỷ lệ dung lượng tải xuống / tải lên (`resp_bytes / orig_bytes`) |
| `orig_to_resp_pkt_ratio` | `DOUBLE` | Tỷ lệ số gói tin chiều đi / chiều về |
| `flow_byts_s` | `DOUBLE` | Tốc độ truyền tải byte trên giây (`total_bytes / duration`) |
| `flow_pkts_s` | `DOUBLE` | Tốc độ truyền tải gói tin trên giây (`total_pkts / duration`) |
| `syn_flag_cnt` | `INT` | Số lượng cờ TCP `SYN` ghi nhận trong lịch sử phiên |
| `fin_flag_cnt` | `INT` | Số lượng cờ TCP `FIN` ghi nhận trong lịch sử phiên |
| `rst_flag_cnt` | `INT` | Số lượng cờ TCP `RST` ghi nhận trong lịch sử phiên |
| `ack_flag_cnt` | `INT` | Số lượng cờ TCP `ACK` ghi nhận trong lịch sử phiên |
| `psh_flag_cnt` | `INT` | Số lượng cờ TCP `PSH` ghi nhận trong lịch sử phiên |
| `urg_flag_cnt` | `INT` | Số lượng cờ TCP `URG` ghi nhận trong lịch sử phiên |

#### Nhóm C — Thống kê vi mô gói tin từ `flow_stats.log` (12 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `pkt_len_min` | `BIGINT` | Kích thước gói tin IP nhỏ nhất trong phiên (byte) |
| `pkt_len_max` | `BIGINT` | Kích thước gói tin IP lớn nhất trong phiên (byte) |
| `pkt_len_mean` | `DOUBLE` | Kích thước trung bình gói tin IP (tính trực tuyến Welford $O(1)$) |
| `pkt_len_std` | `DOUBLE` | Độ lệch chuẩn kích thước gói tin IP |
| `iat_min` | `DOUBLE` | Khoảng trễ giữa 2 gói tin liên tiếp nhỏ nhất (giây) |
| `iat_max` | `DOUBLE` | Khoảng trễ giữa 2 gói tin liên tiếp lớn nhất (giây) |
| `iat_mean` | `DOUBLE` | Khoảng trễ trung bình giữa các gói tin (giây) |
| `iat_std` | `DOUBLE` | Độ lệch chuẩn khoảng trễ giữa các gói tin (giây) |
| `init_fwd_win_bytes` | `INT` | Kích thước TCP Window khởi tạo chiều đi (`-1` nếu không phải TCP) |
| `init_bwd_win_bytes` | `INT` | Kích thước TCP Window khởi tạo chiều về (`-1` nếu không phải TCP) |
| `fwd_header_bytes` | `BIGINT` | Tổng dung lượng header IP + TCP/UDP chiều đi (byte) |
| `bwd_header_bytes` | `BIGINT` | Tổng dung lượng header IP + TCP/UDP chiều về (byte) |

#### Nhóm D — Làm giàu giao thức ứng dụng Core L7 (20 cột)
| Tên cột | Kiểu dữ liệu | Nguồn log | Mô tả |
| :--- | :--- | :--- | :--- |
| `dns_query_count` | `BIGINT` | `dns.log` | Số lượng truy vấn DNS trong phiên |
| `is_dns_error` | `INT` | `dns.log` | `1` nếu mã phản hồi DNS khác `NOERROR` (ví dụ `NXDOMAIN`) |
| `dns_max_query_len` | `INT` | `dns.log` | Độ dài tên miền truy vấn dài nhất (phát hiện DGA / DNS Tunneling) |
| `http_req_count` | `BIGINT` | `http.log` | Số lượng yêu cầu HTTP trong phiên |
| `is_http_error` | `INT` | `http.log` | `1` nếu có mã trạng thái HTTP $\ge 400$ |
| `http_max_uri_len` | `INT` | `http.log` | Độ dài URI lớn nhất (phát hiện SQLi / XSS / Web Attack) |
| `is_obsolete_tls` | `INT` | `ssl.log` | `1` nếu sử dụng phiên bản TLS/SSL lỗi thời (`SSLv3`, `TLSv1.0`, `TLSv1.1`) |
| `ssl_has_sni` | `INT` | `ssl.log` | `1` nếu phiên TLS có trường Server Name Indication (`server_name`) |
| `is_ssl_cert_invalid` | `INT` | `ssl.log` | `1` nếu trạng thái xác thực chứng chỉ TLS khác `ok` |
| `file_transfer_count` | `BIGINT` | `files.log` | Số lượng đối tượng tệp truyền qua kết nối (`conn_uids`) |
| `file_total_bytes` | `BIGINT` | `files.log` | Tổng dung lượng tệp đã truyền nhận (byte) |
| `file_has_executable` | `INT` | `files.log` | `1` nếu phát hiện tệp thực thi/script (`.exe`, `.dll`, `.ps1`, `.bat`, `.sh`...) |
| `weird_event_count` | `BIGINT` | `weird.log` | Số lượng cảnh báo bất thường/vi phạm giao thức của Zeek |
| `weird_has_notice` | `INT` | `weird.log` | `1` nếu sự kiện bất thường kích hoạt Notice Framework |
| `ftp_cmd_count` | `BIGINT` | `ftp.log` | Số lượng lệnh FTP thực thi trong phiên |
| `is_ftp_error` | `INT` | `ftp.log` | `1` nếu mã phản hồi FTP $\ge 400$ (đăng nhập sai / từ chối truy cập) |
| `ftp_has_login` | `INT` | `ftp.log` | `1` nếu phiên có gửi lệnh xác thực `USER` hoặc `PASS` |
| `ssh_session_count` | `BIGINT` | `ssh.log` | Số bản ghi phiên SSH gắn với kết nối |
| `ssh_auth_attempts` | `INT` | `ssh.log` | Số lần thử xác thực SSH tối đa (phát hiện SSH Brute Force) |
| `is_ssh_auth_failed` | `INT` | `ssh.log` | `1` nếu xác thực SSH thất bại (`auth_success == false`) |

#### Nhóm E — Làm giàu giao thức mạng doanh nghiệp Enterprise AD (14 cột)
| Tên cột | Kiểu dữ liệu | Nguồn log | Mô tả |
| :--- | :--- | :--- | :--- |
| `smb_file_ops_count` | `BIGINT` | `smb_files.log` | Số thao tác trên tệp chia sẻ qua SMB |
| `smb_total_file_bytes` | `BIGINT` | `smb_files.log` | Tổng dung lượng tệp thao tác qua SMB (byte) |
| `smb_has_modify_op` | `INT` | `smb_files.log` | `1` nếu có hành vi xóa/đổi tên tệp (`SMB::FILE_DELETE`, `SMB::FILE_RENAME`) |
| `smb_mapping_count` | `BIGINT` | `smb_mapping.log` | Số lượt ánh xạ thư mục chia sẻ SMB |
| `smb_has_admin_share` | `INT` | `smb_mapping.log` | `1` nếu truy cập thư mục quản trị ẩn (`ADMIN$`, `C$`, `IPC$`) |
| `dcerpc_call_count` | `BIGINT` | `dce_rpc.log` | Số lượt gọi thủ tục từ xa DCE/RPC |
| `krb_req_count` | `BIGINT` | `kerberos.log` | Số yêu cầu xác thực vé Kerberos |
| `is_krb_failed` | `INT` | `kerberos.log` | `1` nếu yêu cầu Kerberos thất bại |
| `ntlm_auth_count` | `BIGINT` | `ntlm.log` | Số lượt xác thực NTLM |
| `is_ntlm_failed` | `INT` | `ntlm.log` | `1` nếu xác thực NTLM thất bại |
| `ldap_msg_count` | `BIGINT` | `ldap.log` | Số thông điệp giao thức LDAP |
| `is_ldap_error` | `INT` | `ldap.log` | `1` nếu phản hồi LDAP không chứa trạng thái `success` |
| `ldap_search_count` | `BIGINT` | `ldap_search.log` | Số truy vấn tìm kiếm đối tượng trên Active Directory |
| `ldap_total_results` | `BIGINT` | `ldap_search.log` | Tổng số bản ghi kết quả trả về từ truy vấn LDAP Search |

#### Nhóm F — Siêu dữ liệu quản trị & truy vết (5 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `source_tool` | `STRING` | Công cụ trích xuất (`zeek`) |
| `schema_profile` | `STRING` | Định dạng gói tin nguồn (`pcap` / `pcapng`) |
| `capture_source` | `STRING` | Tên nguồn thu thập (`pcap_stem`) — **Partition Key** |
| `batch_id` | `STRING` | Mã định danh batch nạp dữ liệu |
| `pipeline_version` | `STRING` | Phiên bản mã nguồn pipeline |

---

## 3. Tầng Gold — Nhánh 1: Feature Store (`iceberg.gold`)

Phục vụ trực tiếp cho việc huấn luyện và suy luận các mô hình Học máy / Học sâu phát hiện xâm nhập mạng.

### 3.1. Bảng `iceberg.gold.flow_features`
* **Mục đích:** Kho đặc trưng cấp độ luồng mạng (Flow-Level Feature Store), kết hợp đặc trưng hình thái tỷ lệ, biến đổi logarit, hệ số biến thiên vi mô gói tin, ngữ cảnh cửa sổ trượt 60 giây theo IP nguồn và toàn bộ chỉ số L4/L7.
* **Số lượng cột:** `98` cột | **Partition:** `capture_source`

| Nhóm cột | Danh sách cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- | :--- |
| **Khóa & Cổng (4 cột)** | `uid`, `event_time`, `orig_p`, `resp_p` | `STRING`, `TIMESTAMP`, `INT`, `INT` | Khóa thực thể (`uid`), thời gian sự kiện và cặp cổng nguồn/đích (đã loại bỏ IP thô để tránh overfitting theo địa chỉ IP) |
| **Tỷ lệ & Hình thái (9 cột)** | `feat_total_bytes`, `feat_total_pkts`, `feat_byte_asymmetry_ratio`, `feat_pkt_asymmetry_ratio`, `feat_orig_to_resp_byte_ratio`, `feat_orig_to_resp_pkt_ratio`, `feat_orig_bytes_per_pkt`, `feat_resp_bytes_per_pkt`, `feat_missed_bytes_ratio` | `DOUBLE` | Các chỉ số bất đối xứng lưu lượng hai chiều và mật độ byte trên mỗi gói tin |
| **Log-scale & Biến thiên (7 cột)** | `feat_log_duration`, `feat_log_orig_bytes`, `feat_log_resp_bytes`, `feat_log_orig_pkts`, `feat_log_resp_pkts`, `feat_pkt_len_cv`, `feat_iat_cv` | `DOUBLE` | Biến đổi $\ln(1 + x)$ giảm lệch phân phối đuôi dài và hệ số biến thiên ($CV = \sigma / \mu$) của kích thước gói & độ trễ IAT |
| **Thông lượng (3 cột)** | `feat_orig_byte_rate`, `feat_resp_byte_rate`, `feat_total_pkt_rate` | `DOUBLE` | Tốc độ truyền tải byte và gói tin theo từng chiều trên giây |
| **Mã hóa hành vi L4/L7 (9 cột)** | `feat_is_tcp`, `feat_is_udp`, `feat_is_icmp`, `feat_is_conn_failed`, `feat_is_established_sf`, `feat_is_privileged_resp_port`, `feat_is_ephemeral_orig_port`, `feat_l7_active_protocols`, `feat_l7_total_errors` | `INT` | Đặc trưng nhị phân giao thức, phân loại cổng đặc quyền (`< 1024`), độ sâu giao thức L7 hoạt động và tổng số lỗi L7 |
| **Ngữ cảnh trượt 60s (5 cột)** | `feat_src_flows_60s`, `feat_src_unique_dst_ports_60s`, `feat_src_unique_dst_ips_60s`, `feat_src_failed_conn_ratio_60s`, `feat_src_total_bytes_60s` | `BIGINT`, `INT`, `INT`, `DOUBLE`, `DOUBLE` | Thống kê hành vi của `orig_h` trong cửa sổ trượt `[-60s, 0s]` (bắt PortScan, Brute Force, DDoS) |
| **Đặc trưng L4/FlowStats & L7 kế thừa (58 cột)** | Toàn bộ 12 cột tốc độ/cờ TCP (`fwd_pkt_len_mean`...`urg_flag_cnt`), 12 cột `FlowStats` (`pkt_len_min`...`bwd_header_bytes`), 20 cột Core L7 (`dns_query_count`...`is_ssh_auth_failed`), 14 cột Enterprise L7 (`smb_file_ops_count`...`ldap_total_results`) | `INT` / `BIGINT` / `DOUBLE` | Giữ nguyên từ `silver.unified_flows` để cung cấp đầy đủ tín hiệu vi mô cho mô hình ML |
| **Lineage Metadata (3 cột)** | `capture_source`, `batch_id`, `pipeline_version` | `STRING` | Truy vết nguồn gốc lô dữ liệu (`capture_source` là **Partition Key**) |

### 3.2. Bảng `iceberg.gold.window_metrics`
* **Mục đích:** Kho đặc trưng tổng hợp theo cửa sổ thời gian cố định **1 phút** (`tumbling window`) trên từng IP nguồn `orig_h`, phục vụ phát hiện các cuộc tấn công diện rộng (PortScan, DDoS, Network Scan).
* **Số lượng cột:** `27` cột | **Partition:** `capture_source`

| STT | Tên cột | Kiểu dữ liệu | Mô tả |
| :---: | :--- | :--- | :--- |
| 1 | `window_start` | `TIMESTAMP` | Thời điểm bắt đầu cửa sổ 1 phút |
| 2 | `window_end` | `TIMESTAMP` | Thời điểm kết thúc cửa sổ 1 phút |
| 3 | `orig_h` | `STRING` | Địa chỉ IP nguồn phát sinh lưu lượng trong cửa sổ |
| 4 | `win_flow_count` | `BIGINT` | Tổng số phiên kết nối trong 1 phút |
| 5 | `win_unique_dst_ips` | `BIGINT` | Số lượng IP đích duy nhất mà `orig_h` kết nối tới |
| 6 | `win_unique_dst_ports` | `BIGINT` | Số lượng cổng đích duy nhất mà `orig_h` kết nối tới |
| 7 | `win_dst_port_entropy` | `DOUBLE` | **Shannon Entropy** phân bố cổng đích ($-\sum p_i \log_2 p_i$) — tăng cao khi quét cổng |
| 8 | `win_total_orig_bytes` | `BIGINT` | Tổng số byte gửi đi trong 1 phút |
| 9 | `win_total_resp_bytes` | `BIGINT` | Tổng số byte nhận về trong 1 phút |
| 10 | `win_total_orig_pkts` | `BIGINT` | Tổng số gói tin gửi đi trong 1 phút |
| 11 | `win_total_resp_pkts` | `BIGINT` | Tổng số gói tin nhận về trong 1 phút |
| 12 | `win_avg_duration` | `DOUBLE` | Thời lượng trung bình của các phiên trong cửa sổ |
| 13 | `win_std_duration` | `DOUBLE` | Độ lệch chuẩn thời lượng phiên trong cửa sổ |
| 14 | `win_failed_conn_count` | `BIGINT` | Tổng số kết nối thất bại/bị từ chối |
| 15 | `win_failed_conn_ratio` | `DOUBLE` | Tỷ lệ kết nối thất bại trên tổng số phiên |
| 16 | `win_dns_queries` | `BIGINT` | Tổng số truy vấn DNS trong cửa sổ |
| 17 | `win_dns_errors` | `BIGINT` | Tổng số truy vấn DNS trả về lỗi |
| 18 | `win_http_reqs` | `BIGINT` | Tổng số yêu cầu HTTP trong cửa sổ |
| 19 | `win_http_errors` | `BIGINT` | Tổng số phản hồi HTTP lỗi ($\ge 400$) |
| 20 | `win_weird_events` | `BIGINT` | Tổng số cảnh báo bất thường giao thức (`weird.log`) |
| 21 | `win_file_transfers` | `BIGINT` | Tổng số lượt truyền tải tệp (`files.log`) |
| 22 | `win_ftp_ssh_events` | `BIGINT` | Tổng số sự kiện phiên/lệnh trên FTP và SSH |
| 23 | `win_auth_failures` | `BIGINT` | Tổng số lỗi xác thực cộng gộp (Kerberos + NTLM + SSH + FTP + LDAP) |
| 24 | `win_enterprise_events` | `BIGINT` | Tổng số sự kiện giao thức nội bộ doanh nghiệp (SMB + DCE/RPC + LDAP) |
| 25 | `capture_source` | `STRING` | Nguồn thu thập dữ liệu — **Partition Key** |
| 26 | `batch_id` | `STRING` | Mã định danh batch nạp dữ liệu |
| 27 | `pipeline_version` | `STRING` | Phiên bản mã nguồn pipeline |

---

## 4. Tầng Gold — Nhánh 2: Star Schema Data Model (`iceberg.gold`)

Thiết kế theo mô hình lược đồ hình sao (Star Schema) gồm **1 bảng Fact trung tâm** và **4 bảng Dimension** (trong đó `dim_host` và `dim_port` đóng vai trò Role-Playing Dimension cho cả chiều nguồn và chiều đích), tối ưu cho truy vấn phân tích trên Trino và trực quan hóa trên Apache Superset.

### 4.1. Bảng sự kiện trung tâm `iceberg.gold.fact_flows`
* **Số lượng cột:** `59` cột | **Partition:** `capture_source`, `traffic_direction`

| Nhóm cột | Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- | :--- |
| **Primary Key & Foreign Keys (7 cột)** | `uid` *(PK)*, `time_key` *(FK $\rightarrow$ dim_time)*, `orig_h` *(FK $\rightarrow$ dim_host)*, `resp_h` *(FK $\rightarrow$ dim_host)*, `orig_port_proto_key` *(FK $\rightarrow$ dim_port)*, `resp_port_proto_key` *(FK $\rightarrow$ dim_port)*, `protocol_key` *(FK $\rightarrow$ dim_protocol)* | `STRING` (riêng `time_key` là `TIMESTAMP`) | Khóa chính phiên kết nối và 6 khóa ngoại nối tới 4 bảng Dimension |
| **Degenerate Dimensions (4 cột)** | `event_time`, `conn_state`, `flow_size_category`, `traffic_direction` | `TIMESTAMP`, `STRING` | Thời gian chi tiết, trạng thái kết nối, phân nhóm kích thước gói (`Small (<128B)`, `Medium (128B-1KB)`, `Large (>1KB)`) và hướng lưu lượng (`local`, `outbound`, `inbound`, `external` — **Partition Key**) |
| **L4 Network Measures (9 cột)** | `duration`, `orig_bytes`, `resp_bytes`, `total_bytes`, `missed_bytes`, `orig_pkts`, `resp_pkts`, `total_pkts`, `is_conn_failed` | `DOUBLE` / `BIGINT` / `INT` | Các độ đo lưu lượng tầng giao vận (byte, gói tin, thời lượng, lỗi kết nối) |
| **Core L7 Measures (20 cột)** | `dns_query_count`, `is_dns_error`, `dns_max_query_len`, `http_req_count`, `is_http_error`, `http_max_uri_len`, `is_obsolete_tls`, `ssl_has_sni`, `is_ssl_cert_invalid`, `file_transfer_count`, `file_total_bytes`, `file_has_executable`, `weird_event_count`, `weird_has_notice`, `ftp_cmd_count`, `is_ftp_error`, `ftp_has_login`, `ssh_session_count`, `ssh_auth_attempts`, `is_ssh_auth_failed` | `BIGINT` / `INT` | Các độ đo hành vi ứng dụng cốt lõi (DNS, HTTP, TLS, Files, Weird, FTP, SSH) |
| **Enterprise L7 Measures (14 cột)** | `smb_file_ops_count`, `smb_total_file_bytes`, `smb_has_modify_op`, `smb_mapping_count`, `smb_has_admin_share`, `dcerpc_call_count`, `krb_req_count`, `is_krb_failed`, `ntlm_auth_count`, `is_ntlm_failed`, `ldap_msg_count`, `is_ldap_error`, `ldap_search_count`, `ldap_total_results` | `BIGINT` / `INT` | Các độ đo hành vi nội bộ Active Directory (SMB, DCE/RPC, Kerberos, NTLM, LDAP) |
| **Governance & Lineage (5 cột)** | `source_tool`, `schema_profile`, `batch_id`, `pipeline_version`, `capture_source` | `STRING` | Siêu dữ liệu truy vết nguồn gốc (`capture_source` là **Partition Key**) |

### 4.2. Các bảng chiều (Dimension Tables)

#### Bảng `iceberg.gold.dim_time` (12 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `time_key` | `TIMESTAMP` | **Primary Key** — Mốc thời gian làm tròn đến phút (`yyyy-MM-dd HH:mm:00`) |
| `time_id` | `STRING` | Mã định danh thời gian dạng chuỗi số (`yyyyMMddHHmm`) |
| `date` | `DATE` | Ngày lịch (`yyyy-MM-dd`) |
| `year` | `INT` | Năm |
| `month` | `INT` | Tháng trong năm (`1–12`) |
| `month_name` | `STRING` | Tên tháng tiếng Anh (`January`...`December`) |
| `day_of_month` | `INT` | Ngày trong tháng (`1–31`) |
| `hour` | `INT` | Giờ trong ngày (`0–23`) |
| `minute` | `INT` | Phút trong giờ (`0–59`) |
| `day_of_week` | `STRING` | Thứ trong tuần (`Monday`...`Sunday`) |
| `is_weekend` | `BOOLEAN` | `TRUE` nếu rơi vào Thứ Bảy hoặc Chủ Nhật |
| `hour_bucket` | `STRING` | Khung giờ hiển thị biểu đồ (ví dụ: `09:00 - 09:59`) |

#### Bảng `iceberg.gold.dim_host` (4 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `ip_address` | `STRING` | **Primary Key** — Địa chỉ IPv4, IPv6 hoặc `UNKNOWN` |
| `ip_version` | `STRING` | Phiên bản giao thức IP (`IPv4`, `IPv6`, `Unknown`) |
| `network_zone` | `STRING` | Phân vùng mạng (`Internal Private`, `External Public`, `Loopback`, `Multicast / Broadcast`, `Unknown`) |
| `subnet_24` | `STRING` | Dải mạng con `/24` đối với IPv4 (ví dụ `192.168.10.0/24`), hoặc `IPv6_Subnet` / `UNKNOWN` |

#### Bảng `iceberg.gold.dim_port` (5 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `port_proto_key` | `STRING` | **Primary Key** — Khóa ghép `<port>_<proto>` (ví dụ: `443_tcp`, `53_udp`) |
| `port` | `INT` | Số hiệu cổng (`0–65535`, hoặc `-1` nếu không xác định) |
| `proto` | `STRING` | Giao thức giao vận (`tcp`, `udp`, `icmp`) |
| `port_category` | `STRING` | Phân loại cổng theo IANA (`Well-Known (0-1023)`, `Registered (1024-49151)`, `Dynamic/Private (49152-65535)`, `Unknown`) |
| `common_service` | `STRING` | Tên dịch vụ chuẩn gắn với cổng (`HTTP`, `HTTPS`, `DNS`, `SSH`, `FTP`, `SMB`, `Kerberos`, `LDAP / LDAPS`, `DCE/RPC Endpoint Mapper`, `Ephemeral / Client Port`...) |

#### Bảng `iceberg.gold.dim_protocol` (7 cột)
| Tên cột | Kiểu dữ liệu | Mô tả |
| :--- | :--- | :--- |
| `protocol_key` | `STRING` | **Primary Key** — Khóa ghép `<proto>_<service>` (ví dụ: `tcp_http`, `tcp_ssl`, `udp_dns`) |
| `proto` | `STRING` | Giao thức tầng giao vận/mạng (`tcp`, `udp`, `icmp`) |
| `service` | `STRING` | Dịch vụ ứng dụng Zeek phát hiện (`http`, `ssl`, `dns`, `ssh`, `ftp`, `smb`, `krb`, `ldap`, `unknown`...) |
| `osi_layer` | `STRING` | Tầng tham chiếu OSI tương ứng (`Application (L7)`, `Transport (L4)`, `Network (L3)`) |
| `layer_order` | `INT` | Số thứ tự tầng OSI để sắp xếp trên biểu đồ (`7`, `4`, `3`) |
| `layer_description` | `STRING` | Mô tả chi tiết nhóm giao thức theo tầng OSI |
| `is_encrypted` | `BOOLEAN` | `TRUE` nếu dịch vụ sử dụng mã hóa (`ssl`, `tls`, `ssh`, `quic`, `ftps`, `sftp`, `ldaps`) |

---

## 5. Cấu hình quản trị lưu trữ Iceberg (`TBLPROPERTIES`)

Tất cả các bảng trên được khởi tạo và đồng bộ với bộ thuộc tính quản trị tiêu chuẩn:

* **Định dạng & Nén:** `format-version = '2'`, `write.parquet.compression-codec = 'zstd'`
* **Dọn dẹp Metadata tự động:** `write.metadata.delete-after-commit.enabled = 'true'`, `write.metadata.previous-versions-max = '5'` (riêng bảng Dimension là `'3'`)
* **Chính sách giữ Snapshot (Time Travel):** `history.expire.min-snapshots-to-keep = '5'`, `history.expire.max-snapshot-age-ms = '604800000'` (7 ngày)
* **Nhãn phân loại quản trị:** `governance.layer` (`bronze` / `silver` / `gold`), `governance.owner = 'data-engineering-nids'`, `governance.domain`
```

Tài liệu đặc tả schema đầy đủ cho cả 10 bảng xuyên suốt 3 tầng đã được tạo sẵn để bạn sao chép trực tiếp vào `docs/reference_schema/lakehouse_full_schema.md` hoặc đưa vào báo cáo.