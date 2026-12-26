# Phương pháp lựa chọn loại biểu đồ phù hợp với giá trị đo lường

## 1. Bảng ánh xạ nhanh:

| Mục tiêu | Giá trị đo lường | Biểu đồ | Áp dụng |
| :--- | :--- | :--- | :--- |
| **Chốt số liệu tổng quan**<br>*(KPI Summary)* | Giá trị đơn lẻ (Scalar), độ lớn tổng hợp tức thời | **Big Number**<br>*(kèm Trendline nếu có)* | Đặt ở hàng trên cùng của dashboard để nắm quy mô ngay lập tức (VD: `SUM(total_flows)`, `SUM(total_bytes)`). |
| **Xu hướng liên tục**<br>*(Trend over Time)* | Biến định lượng thay đổi liên tục theo trục thời gian | **Time-series line chart** | Dùng cho chuỗi liên tục (`SUM(total_bytes)` theo `minute_ts`). Giới hạn tối đa **3–4 đường** trên một biểu đồ để tránh rối mắt. |
| **Đột biến sự kiện rời rạc**<br>*(Event Bursts)* | Số đếm sự kiện xuất hiện theo từng khung thời gian cố định | **Time-series bar chart / Stacked bar** | Nhấn mạnh các cụm sự kiện rời rạc thay vì nối liền xu hướng (VD: `SUM(dns_error_flows)`, `SUM(krb_failures)` theo `Hour`). |
| **So sánh & Xếp hạng Top-N**<br>*(Ranking & Comparison)* | Đối chiếu độ lớn giữa các đối tượng có nhãn dài | **Horizontal bar chart** | **Bắt buộc dùng thanh ngang** khi nhãn trục dài như địa chỉ IP (`orig_h`), tên miền hoặc dịch vụ để chữ nằm ngang dễ đọc. |
| **So sánh phân loại ngắn**<br>*(Categorical Comparison)* | Đối chiếu tần suất giữa ít nhóm có nhãn ngắn hoặc có thứ tự | **Vertical column chart** | Dùng khi số nhóm $\le 8$ và nhãn ngắn, đặc biệt với dữ liệu thứ bậc như `flow_size_category` (`Tiny` $\rightarrow$ `Huge`). |
| **Tỷ trọng thành phần đơn cấp**<br>*(Part-to-Whole)* | Phần trăm đóng góp của các thành phần vào tổng 100% | **Pie / Donut chart / Stacked bar** | Chỉ dùng khi số danh mục **$\le 3–4$** và tỷ trọng chênh lệch rõ ràng (VD: tỷ lệ lưu lượng mã hóa `is_encrypted`: `True` vs `False`). |
| **Cấu trúc phân cấp nhiều tầng**<br>*(Hierarchical Breakdown)* | Quan hệ cha–con nhiều cấp độ từ tổng quát đến chi tiết | **Sunburst chart / Treemap** | Biểu diễn cây phân rã như `traffic_direction` $\rightarrow$ `proto` $\rightarrow$ `effective_service` theo `SUM(flow_count)`. |
| **Tương quan & Dị biệt**<br>*(Correlation & Outliers)* | Mối quan hệ giữa 2–3 biến định lượng độc lập | **Scatter plot** / **Bubble chart** | Đặt `orig_pkts` (trục X) và `orig_bytes` (trục Y) để tách biệt **SYN Flood** (nhiều gói, ít byte) với **Data Exfiltration** (byte lớn). |
| **Tra cứu chi tiết đa trường**<br>*(Granular Lookup)* | Dữ liệu định danh kết hợp nhiều chỉ số cần đọc chính xác | **Table** | Đặt ở tầng dưới cùng của dashboard phục vụ điều tra sâu, hỗ trợ tìm kiếm và sắp xếp nhiều cột (`client_ip`, `target_ip`, `service`). |

---

## 2. Yếu tố cần kiểm tra trước khi chọn biểu đồ

### Yếu tố 1: Thang đo toán học & quy tắc gốc 0:
* **Nominal:** Các nhãn không có thứ tự tự nhiên (`orig_h`, `proto`, `conn_state`). Chỉ dùng để gom nhóm hoặc phân tách màu sắc.
* **Ordinal:** Các nhãn có thứ tự logic (`Tiny` $\rightarrow$ `Small` $\rightarrow$ `Medium` $\rightarrow$ `Large` $\rightarrow$ `Huge`). Cần giữ đúng trình tự logic trên trục thay vì sắp xếp theo bảng chữ cái.
* **Ratio:** Với **bar / column chart**, trục giá trị **bắt buộc bắt đầu từ `0`** vì mắt người so sánh dựa trên tỷ lệ chiều dài thanh; cắt bỏ gốc `0` sẽ làm sai lệch trực giác về độ chênh lệch. Ngược lại, **line chart** có thể thu hẹp biên độ trục Y để làm rõ biến động nhỏ.

### Yếu tố 2: Cardinality của 1 nhóm
* **Cardinality cao** (VD: `19,090` IP hoặc `127,598` port): Tuyệt đối không đưa trực tiếp vào pie chart hay line chart vì sẽ tạo ra spaghetti chart không thể đọc. Phải gom nhóm theo dải mạng (`/24`) hoặc giới hạn **Top 10 / Top 20**.
* **Cardinality thấp** (VD: $2–5$ giá trị của `traffic_direction`): Rất lý tưởng để dùng line chart hoặc stacked bar chart khi có thể phân tách theo màu sắc.

### Yếu tố 3: Skewness và chênh lệch thứ nguyên
* **Phân phối lệch phải:** Dữ liệu mạng thường có 95% luồng kích thước nhỏ và 1% luồng bất thường chiếm dung lượng khổng lồ. Không chỉ dựa vào giá trị trung bình `AVG()` (dễ bị kéo lệch bởi ngoại lai), mà cần kết hợp `MAX()`, phân vị `P95/P99` hoặc sử dụng **thang logarit** để nhìn rõ các cụm nhỏ trong dữ liệu.
* **Không trộn dùng chung 2 giá trị đo lương có thứ nguyên chênh lệch lớn trên cùng trục Y.** 

VD: Không vẽ `total_bytes` (hàng trăm tỷ) chung một trục tung với `failed_flows` (hàng nghìn), nếu không chuỗi nhỏ hơn sẽ bị ép bẹp sát đáy. Hãy tách thành 2 biểu đồ hoặc sử dụng biểu đồ 2 trục tung (`Dual-axis`).

### Yếu tố 4: Thứ bậc chính xác của con người khi đọc
Con người giải mã thông tin hình ảnh theo mức độ chính xác giảm dần:
1. **Vị trí trên cùng một trục chuẩn** (line chart, scatter plot) $\rightarrow$ *Chính xác nhất.*
2. **Độ dài thanh thẳng** (bar chart, column chart) $\rightarrow$ *Rất chính xác.*
3. **Góc và diện tích** (pie chart, Treemap, bubble chart) $\rightarrow$ *Kém chính xác hơn* (khó phân biệt 23% và 26% nếu thiếu nhãn số).
4. **Độ đậm nhạt màu sắc** (Heatmap) $\rightarrow$ *Chỉ phù hợp để nhận diện vùng nóng/lạnh tổng quan.*

> **Nguyên tắc vàng:** Bất cứ khi nào mục tiêu là **so sánh chính xác độ lớn**, hãy ưu tiên **bar chart** thay vì pie chart hay bubble chart.

### Yếu tố 5: Ngữ cảnh hành động của người dùng
* **Giám sát tổng quan:** Cần tốc độ đọc dưới 5 giây $\rightarrow$ Ưu tiên KPI Big Numbers và biểu đồ xu hướng ít đường nét, màu sắc nhất quán.
* **Điều tra truy vết:** Cần khả năng drill-down $\rightarrow$ Kết hợp biểu đồ xếp hạng phía trên với bảng chi tiết phía dưới và có **cross-filtering** để bấm vào một IP/giao thức là lọc ra được toàn bộ nhật ký liên quan.

---

## 3. Các lỗi thiết kế biểu đồ phổ biến

1. **Dùng pie chart cho quá 5 danh mục:** Tạo ra các lát cắt quá mỏng, nhãn chữ chồng chéo lên nhau $\rightarrow$ *Đổi sang horizontal bar chart.*
2. **Dùng line chart cho biến rời rạc:** Nối đường thẳng giữa các giao thức (`TCP` — `UDP` — `ICMP`) tạo cảm giác sai lầm rằng có sự biến thiên liên tục giữa chúng $\rightarrow$ *Đổi sang column/bar chart.*
3. **Quên bộ lọc thời gian mặc định trên Superset:** Khi phân tích dữ liệu lịch sử (như CIC-IDS2017 năm 2017), để mặc định `Time Range = Last week` sẽ khiến toàn bộ biểu đồ hiển thị `No data` $\rightarrow$ *Chuyển sang `No filter`.*
4. **Lạm dụng màu sắc ngẫu nhiên:** Dùng màu trung tính (xanh dương/xám) cho lưu lượng bình thường và chỉ dùng màu nổi bật (đỏ/cam) cho các chỉ số lỗi hoặc tấn công.