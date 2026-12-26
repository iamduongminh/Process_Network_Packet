# Bất thường lưu lượng và chất lượng dữ liệu CIC-IDS2017

Tài liệu này tổng hợp toàn bộ quy trình phát hiện, câu truy vấn kiểm chứng, lệnh phân tích gói tin, kết quả đầu ra thực tế và nguyên nhân gốc của các bất thường gây sai lệch chỉ số lưu lượng trong pipeline `Process_Network_Packet`.

## 1. Tổng quan chỉ số và dấu hiệu ban đầu

Khi kiểm tra bảng `iceberg.gold.fact_flows`, tổng dung lượng báo cáo theo công thức `SUM(orig_bytes + resp_bytes)` đạt `1,170.982 GB` trên tổng số `2,119,182` luồng và `56,098,805` gói tin. Trong khi đó, tổng dung lượng thực tế của cả 5 tệp `.pcap` trên đĩa chỉ là `52.433 GB`.

Mức trung bình toàn tập là `20,873 B/pkt`, cao bất thường so với giới hạn MTU Ethernet `1,500 B`. Tuy nhiên, phân vị `p99_bytes_per_pkt` chỉ ở mức `1,040.76 B/pkt`. Điều này cho thấy phần lớn luồng bình thường, còn sai lệch tập trung vào một số lượng nhỏ luồng có giá trị cực đoan.

Phân tách theo dải `bytes_per_pkt` cho thấy 3 nhóm chính:

| Dải `bytes_per_pkt` | Số luồng | Tổng gói | `total_bytes` | `missed_bytes` | Nhận định ban đầu |
| ----- | ----- | ----- | ----- | ----- | ----- |
| `<= 1500` | `2,118,187` | `53,513,360` | `42.881 GB` | `13.362 GB` | Kích thước gói bình thường nhưng có `missed_bytes` cao |
| `1501..65535` | `218` | `2,573,303` | `4.206 GB` | `2.201 GB` | Tỷ lệ byte trên mỗi gói bị phình do chênh lệch số đếm |
| `> 65535` | `777` | `12,142` | `1,123.896 GB` | `44.736 GB` | Vượt trần IPv4, chắc chắn có lỗi nhảy số thứ tự `seq` |

Hai nguồn lớn nhất trong nhóm `> 65535` là `Wednesday-WorkingHours / 172.16.0.1` với `729` luồng chiếm `1,065.920 GB` và `Thursday-WorkingHours / 192.168.10.8` với `54` luồng chiếm `57.534 GB`.

## 2. Xác minh dung lượng thực ở tầng Silver

Để đánh giá mức độ ảnh hưởng lên các cột đặc trưng và tìm thước đo dung lượng thật, ta chạy truy vấn đối chiếu `pkt_len_mean` với `orig_bytes + resp_bytes` trên bảng `iceberg.silver.unified_flows`:

```sql
SELECT
    COUNT(*) AS total_flows,
    COUNT_IF(pkt_len_mean IS NULL) AS null_pkt_len_mean,
    ROUND(SUM(pkt_len_mean * (orig_pkts + resp_pkts)) / 1e9, 3) AS est_actual_ip_gb,
    ROUND(SUM(orig_bytes + resp_bytes) / 1e9, 3) AS reported_tcp_gb,
    ROUND(MAX(pkt_len_mean), 1) AS max_pkt_len_mean,
    MAX(pkt_len_max) AS max_pkt_len_max,
    COUNT_IF(fwd_pkt_len_mean > 65535 OR bwd_pkt_len_mean > 65535) AS corrupted_feature_flows
FROM iceberg.silver.unified_flows;
```

Kết quả đầu ra:

```text
total_flows  null_pkt_len_mean  est_actual_ip_gb  reported_tcp_gb  max_pkt_len_mean  max_pkt_len_max  corrupted_feature_flows
2119182      0                  49.644            1170.982         2166.6            24860            777
```

Như vậy, `pkt_len_mean` lấy từ độ dài gói IP thật nên miễn nhiễm với lỗi nhảy `seq`, trong khi `fwd_pkt_len_mean` và `bwd_pkt_len_mean` đang tính trực tiếp từ `orig_bytes` và `resp_bytes`.

## 3. Lưu ý kỹ thuật khi đọc tệp `.pcap`

Khi chạy `tshark` trực tiếp trên tệp dung lượng `8.3–13.4 GB`, tiến trình giữ bảng trạng thái TCP trong bộ nhớ nên làm cạn RAM và Swap. Ngoài ra, hệ thống có bật profile AppArmor cho `tshark` và `tshark//dumpcap` nên chặn quyền mở đường dẫn tệp trong `/home/`.

Quy trình chuẩn được áp dụng cho mọi bước điều tra là tách mẫu nhỏ bằng `tcpdump` trước, sau đó đọc lại bằng `tshark` qua luồng chuẩn `stdin` với tham số `-r - <`.

## 4. Chi tiết cách phát hiện từng bất thường

### 4.1. Bất thường 1: Tái dùng 4-tuple và đảo gói `SYN-ACK` trước `SYN` ở `172.16.0.1`

#### Cách phát hiện

Nhóm `Wednesday-WorkingHours / 172.16.0.1 → 192.168.10.50:80` có `729` luồng, chiếm `91.03%` tổng dung lượng báo cáo nhưng có `missed_bytes = 0`. Các dòng mẫu đều có `conn_state = SF`, đầy đủ cờ `syn`, `fin`, `rst`, `ack` và `resp_bytes = 11,595 B`.

Để kiểm tra gói tin gốc, ta tách riêng ba cổng nguồn `49146`, `35224` và `35138`:

```bash
tcpdump -n -r - -w - "tcp and host 172.16.0.1 and host 192.168.10.50 and port 80 and port 49146" < Wednesday-WorkingHours.pcap > ~/pcap_debug/wed_49146.pcap
tcpdump -n -r - -w - "tcp and host 172.16.0.1 and host 192.168.10.50 and port 80 and (port 35224 or port 35138)" < Wednesday-WorkingHours.pcap > ~/pcap_debug/wed_35224_35138.pcap
```

Trích xuất trường thời gian, cờ TCP, `seq_raw`, `ack_raw` và độ dài gói bằng `tshark`:

```bash
tshark -n -r - -T fields -e frame.time_utc -e ip.src -e tcp.srcport -e tcp.dstport -e tcp.flags.str -e tcp.seq_raw -e tcp.ack_raw -e ip.len -e tcp.len < ~/pcap_debug/wed_49146.pcap
```

Kết quả đầu ra trích đoạn tại mốc đợt 2 trên cổng `49146`:

```text
1229.195350000  172.16.0.1     49146  80     ··········S·  2854045201  0           60  0    2
1229.195397000  192.168.10.50  80     49146  ·······A··S·  376090900   2854045202  60  0    2
...
1229.367341000  172.16.0.1     49146  80     ·········R··  2854045537  0           40  0    2
1329.519613000  192.168.10.50  80     49146  ·······A··S·  1943656186  126656834   60  0    2
1329.519653000  172.16.0.1     49146  80     ··········S·  126656833   0           60  0    2
```

Trích đoạn tại mốc đợt 2 trên cổng `35138` và `35224`:

```bash
tshark -n -r - -T fields -e frame.time_utc -e ip.src -e tcp.srcport -e tcp.dstport -e tcp.flags.str -e tcp.seq_raw -e tcp.ack_raw -e ip.len -e tcp.len < ~/pcap_debug/wed_35224_35138.pcap > ~/pcap_debug/wed_35224_35138.log && grep -E "13:53:(2[0-9]|3[5-9]|4[0-9])|13:54:(4[5-9]|5[0-5])" ~/pcap_debug/wed_35224_35138.log
```

```text
2017-07-05T13:53:23.871278000Z  172.16.0.1     35138  80     ··········S·  3400924190  0           60  0
...
2017-07-05T13:54:49.011846000Z  192.168.10.50  80     35138  ·······A··S·  4113873265  671382493   60  0
2017-07-05T13:54:49.011853000Z  172.16.0.1     35138  80     ··········S·  671382492   0           60  0
2017-07-05T13:54:49.056854000Z  192.168.10.50  80     35224  ·······A··S·  4271185294  2320015069  60  0
2017-07-05T13:54:49.056856000Z  172.16.0.1     35224  80     ··········S·  2320015068  0           60  0
```

#### Nguyên nhân gốc

Mỗi cổng nguồn của `172.16.0.1` được tái dùng lặp lại theo chu kỳ từ `84` đến `100` giây. Khi phiên mới khởi tạo, gói `SYN-ACK` từ `192.168.10.50:80` được ghi vào tệp `.pcap` sớm hơn gói `SYN` của `172.16.0.1` từ `2` đến `40` micro giây. Vì bản ghi kết nối của phiên cũ vẫn còn trong RAM của Zeek, gói `SYN-ACK` này bị gộp vào đuôi phiên cũ.

| Cổng nguồn | Độ đảo `SYN-ACK` trước `SYN` | `duration` | `orig_bytes` ghi nhận |
| ----- | ----- | ----- | ----- |
| `49146` | `40 µs` | `100.324263 s` | `1,567,578,927 B` |
| `35138` | `7 µs` | `85.140568 s` | `1,565,425,597 B` |
| `35224` | `2 µs` | `69.131326 s` | `1,565,434,801 B` |

Do phiên cũ đã hoàn tất truyền dữ liệu và không còn gói payload nào đến sau `SYN-ACK`, bộ tái lắp ráp TCP của Zeek không sinh `content_gap`, khiến `missed_bytes = 0` trong khi bộ đếm biên `seq` vẫn nhảy khoảng `1.565 GB` mỗi luồng.

### 4.2. Bất thường 2: Quét thô kết hợp nhân đôi gói cục bộ tại `192.168.10.8`

#### Cách phát hiện

Đầu tiên ta chạy truy vấn phân nhóm toàn bộ `54` luồng `> 1500 B/pkt` của `192.168.10.8` trong ngày thứ Năm:

```sql
SELECT
    resp_h,
    resp_p,
    conn_state,
    COUNT(*) AS flows,
    ROUND(SUM(orig_bytes + resp_bytes) / 1e9, 3) AS sum_total_gb,
    ROUND(SUM(missed_bytes) / 1e9, 3) AS sum_missed_gb,
    SUM(syn_flag_cnt) AS syn_flows,
    SUM(rst_flag_cnt) AS rst_flows
FROM iceberg.silver.unified_flows
WHERE capture_source = 'Thursday-WorkingHours'
  AND orig_h = '192.168.10.8'
  AND CAST(orig_bytes + resp_bytes AS DOUBLE) / NULLIF(orig_pkts + resp_pkts, 0) > 1500
GROUP BY 1, 2, 3
ORDER BY sum_total_gb DESC;
```

Kết quả đầu ra:

```text
resp_h          resp_p  conn_state  flows  sum_total_gb  sum_missed_gb  syn_flows  rst_flows
192.168.10.15   135     RSTR        14     27.785        27.785         14         14
192.168.10.14   135     RSTR        21     16.428        16.428         21         21
192.168.10.51   1       RSTRH       4      4.148         0              0          4
192.168.10.15   135     OTH         4      3.383         0              0          0
192.168.10.25   1       RSTRH       1      1.984         0              0          1
192.168.10.14   135     OTH         2      1.706         0              0          0
192.168.10.51   1       RSTR        1      1.612         0              0          1
192.168.10.25   1       RSTR        1      0.487         0              0          1
199.244.49.56   443     RSTR        6      0.001         0              6          6
```

Sau đó ta tách các cổng đại diện của từng nhóm bằng `tcpdump`:

```bash
tcpdump -n -r - -w - "tcp and host 192.168.10.8 and host 192.168.10.15 and port 46932" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_46932.pcap
tcpdump -n -r - -w - "tcp and ((host 192.168.10.8 and host 192.168.10.14 and port 135 and (port 40693 or port 45323 or port 54747 or port 34052 or port 34054)) or (host 192.168.10.8 and host 192.168.10.25 and port 1 and (port 42943 or port 42944)))" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_missing_bundle.pcap
tcpdump -n -r - -w - "tcp and host 192.168.10.8 and host 192.168.10.51 and port 1 and (port 56809 or port 56810)" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_51_56809_56810.pcap
```

Kết quả đầu ra mẫu `thu_46932.pcap` trích xuất qua `tshark`:

```text
0.000000000   192.168.10.8   46932  135    ··········S·  4004347985  3747044382  60  0  2
0.000004000   192.168.10.8   46932  135    ··········S·  4004347985  3747044382  60  0  2
0.000087000   192.168.10.15  135    46932  ·······A··S·  1121620918  4004347986  60  0  2
0.000090000   192.168.10.15  135    46932  ·······A··S·  1121620918  4004347986  60  0  2
2.569172000   192.168.10.8   46932  135    ··········S·  2018802883  3543089865  60  0  2
2.569175000   192.168.10.8   46932  135    ··········S·  2018802883  3543089865  60  0  2
2.569253000   192.168.10.15  135    46932  ·······A··S·  1121620918  4004347986  60  0  2
2.569257000   192.168.10.15  135    46932  ·······A··S·  1121620918  4004347986  60  0  2
21.103913000  192.168.10.15  135    46932  ·········R··  1121620919  4004347986  40  0  2
21.103916000  192.168.10.15  135    46932  ·········R··  1121620919  4004347986  40  0  2
```

Kết quả đầu ra mẫu `thu_51_56809_56810.pcap`:

```text
0.000000000  192.168.10.8   56809  1      ·······A····  3098650830  1908128134  60  0  2
0.000003000  192.168.10.8   56809  1      ·······A····  3098650830  1908128134  60  0  2
0.031190000  192.168.10.8   56810  1      ······U·P··F  3098650830  1908128134  60  0  2
0.031193000  192.168.10.8   56810  1      ······U·P··F  3098650830  1908128134  60  0  2
1.201198000  192.168.10.8   56809  1      ·······A····  416039984   469697181   60  0  2
1.201201000  192.168.10.8   56809  1      ·······A····  416039984   469697181   60  0  2
1.232413000  192.168.10.8   56810  1      ······U·P··F  416039984   469697181   60  0  2
1.232416000  192.168.10.8   56810  1      ······U·P··F  416039984   469697181   60  0  2
```

#### Nguyên nhân gốc

1. **Nhân đôi gói ở tầng capture:** Toàn bộ gói tin thuộc các luồng của `192.168.10.8` đều xuất hiện hai bản giống hệt nhau, cách nhau `2–4 µs`, một số cặp cách `47–49 µs`.
2. **Nhóm `RSTR` cổng `135`:** Host `192.168.10.8` gửi hai gói `SYN` trên cùng cổng nguồn cách nhau `2.57–2.85 s` với số `seq` khác hẳn nhau và có `ack_raw` khác `0`. Máy đích bỏ qua `SYN` thứ hai và tiếp tục gửi lại `SYN-ACK` của `SYN` đầu tiên. Zeek đặt lại `start_seq` theo `SYN` thứ hai nên coi khoảng chênh với `SYN-ACK` cũ là dữ liệu bị mất, dẫn tới `orig_bytes = missed_bytes`.
3. **Nhóm `OTH` cổng `135`:** Gồm các gói thăm dò `NULL` không bật cờ và gói `ACK` trên cổng `34052`, `34054`. Hai đợt thăm dò cách nhau `2.6 s` với hai số `seq` khác nhau làm `orig_bytes` nhảy `852,923,505 B` và `missed_bytes = 0`.
4. **Nhóm cổng `1`:** Gồm gói thăm dò `ACK` đi trước gói `Xmas` đúng `31.19 ms` trên các cổng `56809/56810` đích `.51` và `42943/42944` đích `.25`. Đợt thứ hai lặp lại sau `1.19–1.20 s` làm `orig_bytes` nhảy khống. Riêng cổng `42943` có gói `RST` trả về phản chiếu `ack_raw` vào `seq_raw` tạo khoảng cách nhỏ hơn `2^31`, khiến `resp_bytes` nhảy thêm `1,497,016,431 B`.

#### Kiểm chứng phạm vi nhân đôi gói

Để xác định hiện tượng nhân đôi gói xảy ra trên toàn mạng hay chỉ ở `192.168.10.8`, ta truy vấn 3 luồng bình thường không liên quan đến `192.168.10.8` trong đúng khung `18:15 UTC`:

```sql
SELECT event_time, orig_h, orig_p, resp_h, resp_p, orig_pkts, resp_pkts, orig_bytes + resp_bytes AS total_bytes
FROM iceberg.silver.unified_flows
WHERE capture_source = 'Thursday-WorkingHours'
  AND event_time BETWEEN TIMESTAMP '2017-07-06 18:15:00+00:00' AND TIMESTAMP '2017-07-06 18:25:00+00:00'
  AND orig_h <> '192.168.10.8'
  AND resp_h <> '192.168.10.8'
  AND proto = 'tcp'
  AND conn_state = 'SF'
  AND orig_pkts + resp_pkts BETWEEN 10 AND 30
  AND missed_bytes = 0
LIMIT 3;
```

Kết quả đầu ra:

```text
event_time                         orig_h         orig_p  resp_h          resp_p  orig_pkts  resp_pkts  total_bytes
2017-07-06T18:15:06.657289+00:00   192.168.10.17  49157   35.161.252.150  443     16         13         4824
2017-07-06T18:15:33.840576+00:00   192.168.10.19  54249   69.65.38.88     443     10         6          1615
2017-07-06T18:15:49.575647+00:00   192.168.10.9   8308    172.217.10.142  443     13         10         4491
```

Tách 3 luồng trên bằng `tcpdump` rồi đếm gói trùng bằng `tshark` và `awk`:

```bash
tcpdump -n -r - -w - "tcp and port 443 and ((host 192.168.10.17 and host 35.161.252.150 and port 49157) or (host 192.168.10.19 and host 69.65.38.88 and port 54249) or (host 192.168.10.9 and host 172.217.10.142 and port 8308))" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_1815_bg.pcap
```

```text
DUP dt=10088019us len=0 2017-07-06T18:15:27.088470000Z 192.168.10.17:49157->35.161.252.150:443 [·······A····] seq=3444966717 ack=2586355389
DUP dt=3us len=0 2017-07-06T18:15:33.949367000Z 192.168.10.19:54249->69.65.38.88:443 [·········R··] seq=102912094 ack=0
DUP dt=1us len=0 2017-07-06T18:15:49.834079000Z 192.168.10.9:8308->172.217.10.142:443 [·········R··] seq=1997569578 ack=1997569578
total_pkts=68 (49157=29 54249=16 8308=23) empty_dups=11 data_dups=0
```

Kết quả cho đúng `68` gói khớp với bảng Silver, `data_dups = 0` và `11` gói trùng rỗng đều là keep-alive chu kỳ `10 s` hoặc `RST` đóng phiên. Điều này chứng minh hiện tượng nhân đôi gói chỉ khu trú trên đường lưu lượng của `192.168.10.8`.

### 4.3. Bất thường 3: Hai gói `SYN-ACK` khác `ISN` ở `Tuesday / 192.168.10.17`

#### Cách phát hiện

Truy vấn chi tiết 5 luồng `> 1500 B/pkt` của `192.168.10.17` trong ngày thứ Ba cho thấy 4 luồng đích `104.244.46.167` và `.199` có `pkt_len_max` bằng `7,292 B` và `8,740 B`, còn riêng luồng `52548 → 23.194.110.133:443` chỉ có `23` gói, `pkt_len_max = 1,500 B` nhưng `resp_bytes = 523,302,635 B` và `missed_bytes = 523,298,661 B`.

Ta tách cả cổng `52548` và cổng đại diện `42198` trong một lượt đọc tệp thứ Ba:

```bash
tcpdump -n -r - -w - "tcp and host 192.168.10.17 and port 443 and ((host 23.194.110.133 and port 52548) or (host 104.244.46.167 and port 42198))" < Tuesday-WorkingHours.pcap > ~/pcap_debug/tue_10_17_bundle.pcap
```

Kết quả đầu ra trích đoạn cổng `52548`:

```text
2017-07-04T14:50:38.471970000Z  192.168.10.17   52548  443    ··········S·  2822563301  0           60  0
2017-07-04T14:50:39.470000000Z  192.168.10.17   52548  443    ··········S·  2822563301  0           60  0
2017-07-04T14:50:39.507305000Z  23.194.110.133  443    52548  ·······A··S·  1010426356  2822563302  60  0
2017-07-04T14:50:39.507431000Z  192.168.10.17   52548  443    ·······A····  2822563302  1010426357  52  0
2017-07-04T14:50:39.508296000Z  23.194.110.133  443    52548  ·······A··S·  487127695   2822563302  60  0
2017-07-04T14:50:39.508387000Z  192.168.10.17   52548  443    ·······A····  2822563302  1010426357  52  0
```

Kết quả thống kê cổng `42198`:

```text
    170 1
pkts=170 ip_gt_1500=63 max_ip_len=7292 lost=1 retx=20 ooo=7
```

#### Nguyên nhân gốc

Trên cổng `52548`, client gửi hai gói `SYN` cách nhau `1.0 s` cùng `ISN = 2,822,563,301`. Máy chủ trả về hai gói `SYN-ACK` cách nhau `0.991 ms` nhưng mang hai số `ISN` khác nhau là `1,010,426,356` và `487,127,695`.

Client tiếp tục truyền nhận theo `ISN` đầu tiên với tổng payload chiều về chỉ `3,974 B`. Trong khi đó, Zeek neo `start_seq` chiều về vào `SYN-ACK` thứ hai nên phát sinh khoảng trống ảo `1,010,426,357 - 487,127,696 = 523,298,661 B`, làm `resp_bytes` vọt lên `523,302,635 B`.

Riêng cổng `42198` và 3 luồng `104.244.46.x` còn lại có `170/170` gói checksum hợp lệ và `63/170` gói lớn hơn `1,500 B`, thực chất thuộc nhóm bất thường GRO/LRO dưới đây.

### 4.4. Bất thường 4: Gói gộp GRO/LRO đến trễ sau `ACK`

#### Cách phát hiện

Đối chiếu các luồng dung lượng lớn đích `13.107.4.50` trên bảng Silver:

```sql
SELECT
    capture_source,
    orig_h,
    conn_state,
    duration,
    orig_pkts + resp_pkts AS total_pkts,
    orig_bytes + resp_bytes AS reported_tcp_bytes,
    missed_bytes,
    ROUND(pkt_len_mean * (orig_pkts + resp_pkts), 0) AS est_ip_bytes,
    ROUND(pkt_len_mean, 1) AS pkt_len_mean,
    pkt_len_max
FROM iceberg.silver.unified_flows
WHERE resp_h = '13.107.4.50'
  AND orig_bytes + resp_bytes > 1000000000
ORDER BY reported_tcp_bytes DESC
LIMIT 10;
```

Kết quả đầu ra:

```text
capture_source          orig_h         conn_state  duration    total_pkts  reported_tcp_bytes  missed_bytes  est_ip_bytes  pkt_len_mean  pkt_len_max
Thursday-WorkingHours   192.168.10.15  RSTR        736.693227  2450874     3068151283          1337110994    3167129816    1292.2        8800
Friday-WorkingHours     192.168.10.15  RSTR        710.301351  2466364     3068151240          1331533012    3167976614    1284.5        10260
Wednesday-WorkingHours  192.168.10.15  SF          689.865761  2458132     3068141019          1467211564    3167715499    1288.7        7340
Monday-WorkingHours     192.168.10.15  RSTR        654.040011  2434279     3068114973          925807882     3166662849    1300.9        7340
Wednesday-WorkingHours  192.168.10.14  RSTR        643.932216  1909094     2374928750          1106628655    2451941003    1284.3        10260
Tuesday-WorkingHours    192.168.10.14  SF          597.664433  1873068     2374916510          773707938     2450357031    1308.2        11720
Monday-WorkingHours     192.168.10.14  RSTR        568.723210  1858956     2374883431          817933977     2449599720    1317.7        8800
Tuesday-WorkingHours    192.168.10.15  RSTR        576.378349  1526795     1868187368          741571535     1929949509    1264.1        11720
Tuesday-WorkingHours    192.168.10.15  RSTO        300.659518  948074      1205092374          516490694     1243371945    1311.5        10260
```

Tiếp theo ta tách mẫu `5,000` gói đầu của `13.107.4.50` và luồng lớn nhất nhóm `1501..65535` là `192.168.10.15:52424 → 165.254.0.106:80`:

```bash
tcpdump -n -r - -c 5000 -w - "tcp and host 192.168.10.15 and host 13.107.4.50" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_13_107_sample.pcap
tcpdump -n -r - -c 5000 -w - "tcp and host 192.168.10.15 and host 165.254.0.106 and port 80 and port 52424" < Thursday-WorkingHours.pcap > ~/pcap_debug/thu_g2_165_sample.pcap
```

Kết quả kiểm tra checksum, gói trùng lặp và phân đoạn lớn của `thu_13_107_sample.pcap`:

```text
   5000 1
empty_dups=91 data_dups=0
```

Kết quả kiểm tra của `thu_g2_165_sample.pcap`:

```text
   5000 1
empty_dups=451 data_dups=0
pkts=5000 ip_gt_1500=1122 max_ip_len=5852 lost=5 retx=658 ooo=178
0.076722000  165.254.0.106  80     52424  ·······A····  3874417382  1192417941  1500  1460
0.076909000  192.168.10.15  52424  80     ·······A····  1192417941  3874421762  40    0
0.076911000  165.254.0.106  80     52424  ·······A····  3874418842  1192417941  2960  2920
0.077099000  192.168.10.15  52424  80     ·······A····  1192417941  3874423222  40    0
0.077103000  165.254.0.106  80     52424  ·······A····  3874421762  1192417941  2960  2920
```

Toàn bộ `5,000/5,000` gói ở cả hai mẫu đều hợp lệ và không có gói dữ liệu nào bị nhân đôi.

#### Nguyên nhân gốc

Hệ thống bắt gói bật cơ chế gom gói GRO hoặc LRO. Trên đường truyền thật, server gửi các gói `1,460 B` rời nhau và client gửi `ACK` ngay khi nhận. Tại điểm bắt gói, các phân đoạn của server bị giữ lại để gộp thành siêu gói `2,960 B`, `5,852 B` đến `13,180 B` rồi mới xả vào tệp `.pcap` trễ hơn `ACK` của client từ `2` đến `4` micro giây.

Hệ quả là Wireshark gắn nhãn `[TCP ACKed unseen segment]` và `[TCP Spurious Retransmission]`, còn Zeek ghi nhận `content_gap` ảo làm phình `missed_bytes` dù gói dữ liệu vẫn nằm đầy đủ trong tệp `.pcap`. Do đó công thức `total_bytes - missed_bytes` không phản ánh đúng lưu lượng thực.

## 5. Phạm vi mẫu và giới hạn

* Nhóm `Wednesday / 172.16.0.1` mới kiểm chứng trực tiếp cấp gói tin trên `3/729` cổng nguồn; phần còn lại được suy luận từ cùng khuôn mẫu `~1.46 GB` mỗi luồng và `missed_bytes = 0`.
* Nhóm `Thursday / 192.168.10.8 → 192.168.10.15:135 OTH` gồm `4` luồng `3.383 GB` chưa tách mẫu riêng nhưng cùng cấu trúc với `34052` và `34054`.
* Sáu luồng `192.168.10.8 → 199.244.49.56:443` chỉ chiếm khoảng `1 MB` nên không tách gói tin.
* Hai mẫu GRO/LRO là `thu_13_107_sample.pcap` và `thu_g2_165_sample.pcap` được kiểm tra trên `5,000` gói đầu tiên của mỗi luồng.
* Không có nhật ký hạ tầng phòng thí nghiệm gốc để khẳng định tuyệt đối thiết bị nào gây mirror riêng tại `192.168.10.8` hay cân bằng tải tạo hai `SYN-ACK` khác `ISN` tại `23.194.110.133:443`.

## 6. Khuyến nghị sửa pipeline và KPI

1. Ngừng sử dụng `SUM(orig_bytes + resp_bytes)` và `total_bytes - missed_bytes` làm chỉ số lưu lượng chính.
2. Chuyển sang dùng `orig_ip_bytes + resp_ip_bytes` từ Zeek; trong thời gian chưa ingest hai cột này thì dùng tạm `SUM(pkt_len_mean * (orig_pkts + resp_pkts))` với kết quả `49.644 GB`.
3. Gắn cờ chất lượng dữ liệu theo ngưỡng `bytes_per_pkt`:
   * Trên `65,535 B/pkt` gắn nhãn `SEQ_JUMP_OR_FLOW_COLLISION`.
   * Từ `1,501` đến `65,535 B/pkt` gắn nhãn `GRO_LRO_OR_JUMBO`.
   * Từ `1,500 B/pkt` trở xuống gắn nhãn `NORMAL`.