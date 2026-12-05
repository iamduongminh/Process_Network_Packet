# Báo cáo thống kê benchmark khi dùng Zeek phân tích PCAP của CIC-IDS-2017

- **Lệnh thực thi:** `bash tests/zeek_benchmark.sh` (`zeek -C -r <file.pcap> Log::default_logdir=data/lakehouse/bronze/<stem>`)
- **Nguồn dữ liệu:** `data/lakehouse/bronze/*-WorkingHours/*.log`
- **Trạng thái thoát cả 5 file:** `Exit status: 0` (hoàn tất không lỗi)
- **Tổng số dòng toàn bộ log (5 ngày):** `5,869,797` dòng

---

## 1. Bảng tổng hợp hiệu năng & tài nguyên thực thi

| Dataset File | User Time (s) | System Time (s) | CPU Usage (%) | Elapsed Time | Elapsed (s) | Peak RSS (kB) | Peak RSS (MB) | FS Inputs (blocks) | FS Outputs (blocks) | Folder size | Exit Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Monday-WorkingHours.pcap` | 180.23 | 14.66 | 108% | `2:59.76` | 179.76 | 161,460 | 157.68 | 21,190,336 | 424,648 | 207M | 0 |
| `Tuesday-WorkingHours.pcap` | 167.40 | 13.97 | 107% | `2:48.15` | 168.15 | 173,568 | 169.50 | 21,617,848 | 369,232 | 180M | 0 |
| `Wednesday-WorkingHours.pcap` | 310.11 | 20.67 | 108% | `5:06.12` | 306.12 | 420,452 | 410.60 | 26,223,096 | 587,592 | 286M | 0 |
| `Thursday-WorkingHours.pcap` | 157.15 | 12.65 | 109% | `2:35.40` | 155.40 | 179,136 | 174.94 | 16,226,016 | 359,088 | 175M | 0 |
| `Friday-WorkingHours.pcap` | 189.39 | 13.60 | 110% | `3:04.22` | 184.22 | 213,640 | 208.63 | 17,274,640 | 487,192 | 238M | 0 |
| **Tổng cộng (5 ngày)** | **1,004.28** | **75.55** | **~108.4%** | **16:33.65** | **993.65** | **420,452 (Max)** | **410.60 (Max)** | **102,531,936** | **2,227,752** | **1,086M (~1.06 GB)** | **0** |

---

## 2. Thống kê số dòng các file log theo từng ngày

### 2.1. Tổng hợp nhóm log theo ngày

| Ngày (`*-WorkingHours`) | Số loại log | `conn.log` | `dns.log` | `ssl.log` | `http.log` | `files.log` | `weird.log` | Các log khác | Tổng dòng trong ngày |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Monday-WorkingHours` | 21 | 375,421 | 440,914 | 92,984 | 54,969 | 60,200 | 3,613 | 47,910 | **1,076,011** |
| `Tuesday-WorkingHours` | 21 | 323,334 | 395,283 | 63,992 | 48,594 | 58,705 | 3,004 | 52,519 | **945,431** |
| `Wednesday-WorkingHours` | 22 | 509,358 | 395,770 | 66,318 | 223,700 | 230,645 | 29,591 | 43,727 | **1,502,710** |
| `Thursday-WorkingHours` | 22 | 363,769 | 368,151 | 57,245 | 56,296 | 65,048 | 3,869 | 43,667 | **958,045** |
| `Friday-WorkingHours` | 21 | 547,345 | 377,784 | 52,556 | 150,639 | 156,200 | 64,579 | 46,454 | **1,389,600** |
| **Tổng cộng (5 ngày)** | — | **2,119,227** | **1,977,902** | **333,095** | **534,198** | **570,798** | **104,656** | **234,277** | **5,869,797** |

### 2.2. Chi tiết số dòng từng file `.log` theo từng ngày

| Tên file `.log` | Monday | Tuesday | Wednesday | Thursday | Friday | Tổng 5 ngày |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `conn.log` | 375,421 | 323,334 | 509,358 | 363,769 | 547,345 | 2,119,227 |
| `dns.log` | 440,914 | 395,283 | 395,770 | 368,151 | 377,784 | 1,977,902 |
| `files.log` | 60,200 | 58,705 | 230,645 | 65,048 | 156,200 | 570,798 |
| `http.log` | 54,969 | 48,594 | 223,700 | 56,296 | 150,639 | 534,198 |
| `ssl.log` | 92,984 | 63,992 | 66,318 | 57,245 | 52,556 | 333,095 |
| `weird.log` | 3,613 | 3,004 | 29,591 | 3,869 | 64,579 | 104,656 |
| `ocsp.log` | 19,723 | 19,487 | 21,335 | 20,379 | 18,990 | 99,914 |
| `ntp.log` | 16,975 | 15,516 | 12,633 | 14,169 | 13,926 | 73,219 |
| `x509.log` | 2,378 | 2,400 | 2,505 | 2,398 | 2,396 | 12,178 |
| `ftp.log` | 926 | 5,087 | 1,161 | 1,136 | 1,079 | 9,389 |
| `ssh.log` | 1,061 | 4,029 | 1,069 | 1,120 | 1,020 | 8,299 |
| `ldap_search.log` | 1,346 | 1,553 | 1,283 | 1,770 | 1,723 | 7,675 |
| `kerberos.log` | 1,226 | 1,259 | 1,027 | 1,021 | 1,151 | 5,684 |
| `ldap.log` | 750 | 920 | 705 | 609 | 747 | 3,731 |
| `dce_rpc.log` | 501 | 659 | 506 | 816 | 612 | 3,094 |
| `smb_mapping.log` | 312 | 401 | 376 | 477 | 371 | 1,937 |
| `smb_files.log` | 312 | 442 | 314 | 343 | 374 | 1,785 |
| `analyzer.log` | 404 | 538 | 389 | 284 | 392 | 2,007 |
| `mqtt_connect.log` | — | — | 580 | 10 | — | 590 |
| `ntlm.log` | 46 | 44 | 42 | 188 | 42 | 362 |
| `pe.log` | 13 | 12 | 12 | 13 | 16 | 68 |
| `packet_filter.log` | 10 | 10 | 10 | 10 | 10 | 50 |
| `websocket.log` | 10 | — | 11 | 11 | — | 32 |

---

## 3. Nhận xét tổng hợp

- **Thời gian & tài nguyên xử lý:** Tổng thời gian thực tế cho cả 5 ngày là `16:33.65` (`993.65s`), nhanh nhất là `Thursday-WorkingHours.pcap` (`2:35.40`) và lâu nhất là `Wednesday-WorkingHours.pcap` (`5:06.12`). CPU duy trì quanh `107%–110%` (~1 core) và đỉnh RAM (Peak RSS) dao động từ `157.68 MB` (`Monday`) đến `410.60 MB` (`Wednesday`).
- **Dung lượng tầng Bronze:** Tổng dung lượng log Bronze đạt `1,086M` (~1.06 GB), lớn nhất ở `Wednesday` (`286M`, `587,592` blocks output) và nhỏ nhất ở `Thursday` (`175M`, `359,088` blocks output).
- **Phân bố bản ghi theo giao thức & ngày:** `conn.log` (`2,119,227` dòng) và `dns.log` (`1,977,902` dòng) chiếm tỷ trọng lớn nhất ở cả 5 ngày. `Wednesday` có tổng số dòng cao nhất (`1,502,710` dòng, nổi bật với `http.log` `223,700` và `files.log` `230,645`), trong khi `Friday` ghi nhận `conn.log` cao nhất (`547,345` dòng) và `weird.log` tăng đột biến lên `64,579` dòng (so với `3,004–3,869` dòng ở Thứ Hai, Thứ Ba, Thứ Năm).