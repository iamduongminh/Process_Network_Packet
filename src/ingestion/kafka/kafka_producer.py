import json
import time
from confluent_kafka import Producer

# Cấu hình kết nối tới Kafka Docker
conf = {'bootstrap.servers': 'localhost:9092'}
producer = Producer(conf)

def delivery_report(err, msg):
    if err is not None:
        print(f"[ERROR] Message delivery failed: {err}")

def tail_and_publish(file_path, topic_name):
    print(f"[Kafka] Streaming data from {file_path} to topic '{topic_name}'...")
    try:
        with open(file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    # Đẩy từng dòng JSON vào Kafka topic
                    producer.produce(topic_name, line.encode('utf-8'), callback=delivery_report)
                    producer.poll(0)
                    time.sleep(0.01) # Giả lập luồng streaming trễ 10ms
            producer.flush()
            print(f"[Kafka] Completed publishing to '{topic_name}'.")
    except FileNotFoundError:
        print(f"[ERROR] File not found: {file_path}. Run Zeek extraction first.")

if __name__ == '__main__':
    log_dir = "../zeek_raw"
    # Giả lập đọc tuần tự 4 file và đẩy vào 4 topic khác nhau
    tail_and_publish(f"{log_dir}/conn.log", "zeek_conn")
    tail_and_publish(f"{log_dir}/dns.log", "zeek_dns")
    tail_and_publish(f"{log_dir}/http.log", "zeek_http")
    tail_and_publish(f"{log_dir}/ssl.log", "zeek_ssl")