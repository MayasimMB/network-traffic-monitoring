from scapy.all import sniff, Ether, IP, TCP, UDP
import threading
import time
from collections import defaultdict
import socket
import matplotlib.pyplot as plt

# Data structures to track event data and metrics
event_data = {
    "Ethernet": [],
    "TCP": [],
    "UDP": []
}
unique_ips = set()
unique_macs = set()
latency_data = {}
throughput_data = defaultdict(int)
throughput_log = []
exit_flag = threading.Event()
connections_count = 0  # Track total connections for TCP server

# Update the event data dictionary and unique address sets
def update_event_data(protocol, src_addr, dest_addr, message_size, timestamp):
    event_data[protocol].append(message_size)
    throughput_data[protocol] += message_size  # Update throughput
    if protocol == "Ethernet":
        unique_macs.add(src_addr)
    else:
        unique_ips.add(src_addr)

    # Track latency for TCP/UDP
    if protocol in ["TCP", "UDP"]:
        conn_key = (src_addr, dest_addr)
        if conn_key not in latency_data:
            latency_data[conn_key] = {"start": timestamp}
        else:
            latency_data[conn_key]["end"] = timestamp

# Log captured packets to a file and update event data
def log_event(protocol, src_addr, dest_addr, message_size, timestamp):
    timestamp_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
    log_message = f"{timestamp_str} - {protocol} - Source: {src_addr}, Destination: {dest_addr}, Size: {message_size} bytes\n"
    with open("network_events.log", "a") as log_file:
        log_file.write(log_message)
    print(log_message)
    update_event_data(protocol, src_addr, dest_addr, message_size, timestamp)

# Process each captured packet
def process_packet(packet):
    if exit_flag.is_set():
        return False  # Stop sniffing if exit flag is set

    timestamp = time.time()

    # Ethernet layer
    if packet.haslayer(Ether):
        eth_src = packet[Ether].src
        eth_dst = packet[Ether].dst
        message_size = len(packet)
        log_event("Ethernet", eth_src, eth_dst, message_size, timestamp)

    # IP layer and specific protocols (TCP/UDP)
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dest_ip = packet[IP].dst
        message_size = len(packet)

        if packet.haslayer(TCP):
            log_event("TCP", src_ip, dest_ip, message_size, timestamp)
        elif packet.haslayer(UDP):
            log_event("UDP", src_ip, dest_ip, message_size, timestamp)

# Start sniffing packets
def start_sniffing():
    print("Starting packet sniffing...")
    sniff(filter="ip or tcp or udp", prn=process_packet, store=0, stop_filter=lambda x: exit_flag.is_set())

# Task 5: TCP Server for Multi-Connection Management
def handle_client(client_socket, client_address):
    """Handle communication with a connected client."""
    global connections_count
    print(f"New connection from {client_address}")
    connections_count += 1
    try:
        while True:
            data = client_socket.recv(1024)
            if not data:
                break
            client_socket.send(f"Echo: {data.decode('utf-8')}".encode('utf-8'))
    except Exception as e:
        print(f"Error with client {client_address}: {e}")
    finally:
        print(f"Connection from {client_address} closed.")
        client_socket.close()

def start_tcp_server():
    """Start a TCP server to handle multiple connections."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 9999))
    server.listen(5)
    print("TCP Server listening on 0.0.0.0:9999")
    try:
        while not exit_flag.is_set():
            client_socket, client_address = server.accept()
            threading.Thread(target=handle_client, args=(client_socket, client_address), daemon=True).start()
    except Exception as e:
        print(f"Server error: {e}")
    finally:
        server.close()

# Run the TCP server as a thread
threading.Thread(target=start_tcp_server, daemon=True).start()

# Task 6: Real-Time Statistics Display
def display_statistics():
    """Display summarized statistics every 30 seconds."""
    while not exit_flag.is_set():
        time.sleep(30)
        print("\n--- Real-Time Statistics ---")
        for protocol, sizes in event_data.items():
            total_connections = len(sizes)
            avg_size = sum(sizes) / total_connections if total_connections > 0 else 0
            print(f"{protocol} Connections: {total_connections}, Average Packet Size: {avg_size:.2f} bytes")
        print(f"Unique IP Addresses: {len(unique_ips)}")
        print(f"Unique MAC Addresses: {len(unique_macs)}")
        print(f"TCP Server Connections: {connections_count}")
        print("-------------------------\n")

# Task 3: Calculate throughput periodically
def calculate_throughput(interval=10):
    while not exit_flag.is_set():
        time.sleep(interval)
        current_throughput = {protocol: (total_bytes * 8) / interval for protocol, total_bytes in throughput_data.items()}
        throughput_log.append((time.time(), current_throughput))
        print("\n--- Throughput (bps) ---")
        for protocol, bps in current_throughput.items():
            print(f"{protocol}: {bps:.2f} bps")
        throughput_data.clear()

# Task 4: Calculate latency
def calculate_latency():
    total_latency = 0
    count = 0
    for conn_key, times in latency_data.items():
        if "start" in times and "end" in times:
            latency = (times["end"] - times["start"]) * 1000  # Convert to ms
            total_latency += latency
            count += 1
    avg_latency = total_latency / count if count > 0 else 0
    print(f"\nAverage Latency: {avg_latency:.2f} ms")
    print("-------------------------\n")

# Task 8: Visualize results
def visualize_results():
    print("Generating visualization...")

    # Throughput Over Time
    plt.figure()
    for protocol in event_data.keys():
        times = [entry[0] for entry in throughput_log]
        values = [entry[1].get(protocol, 0) for entry in throughput_log]
        plt.plot(times, values, label=protocol)
    plt.title("Throughput Over Time")
    plt.xlabel("Time (s)")
    plt.ylabel("Throughput (bps)")
    plt.legend()
    plt.show()

    # Latency Distribution
    latencies = [(times["end"] - times["start"]) * 1000 for times in latency_data.values() if "start" in times and "end" in times]
    plt.figure()
    plt.hist(latencies, bins=10, color='blue', edgecolor='black')
    plt.title("Latency Distribution")
    plt.xlabel("Latency (ms)")
    plt.ylabel("Frequency")
    plt.show()

    # Protocol Usage
    plt.figure()
    protocol_counts = {protocol: len(event_data[protocol]) for protocol in event_data}
    plt.bar(protocol_counts.keys(), protocol_counts.values(), color='green')
    plt.title("Protocol Usage")
    plt.xlabel("Protocol")
    plt.ylabel("Packet Count")
    plt.show()

# Main execution logic
if __name__ == "__main__":
    sniff_thread = threading.Thread(target=start_sniffing)
    sniff_thread.start()

    stats_thread = threading.Thread(target=display_statistics)
    stats_thread.start()

    throughput_thread = threading.Thread(target=calculate_throughput)
    throughput_thread.start()

    try:
        while not exit_flag.is_set():
            time.sleep(1)  # Keep the main thread alive
    except KeyboardInterrupt:
        print("\nStopping Network Event Logger.")
        exit_flag.set()
    finally:
        sniff_thread.join()
        stats_thread.join()
        throughput_thread.join()
        calculate_latency()
        visualize_results()
        print("Sniffing stopped.")
