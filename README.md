# Network Traffic Monitoring System

## Overview
This project implements a real-time network monitoring system using Python. It captures and analyzes network packets across Ethernet, IP, TCP, and UDP layers to monitor network activity and examine performance metrics.

The system also includes a multithreaded TCP server that handles multiple client connections simultaneously.

## Project Objectives
- Capture and analyze network packets in real time.
- Record packet details, including timestamps, source and destination addresses, protocols, and packet sizes.
- Calculate network throughput and latency.
- Monitor network statistics, including unique IP and MAC addresses.
- Handle multiple TCP client connections simultaneously.
- Visualize network performance metrics using charts.

## Key Features

### 1. Packet Capture and Analysis
I used **Scapy** to capture network packets and extract information from Ethernet, IP, TCP, and UDP layers, including:
- Source and destination addresses.
- Protocol types.
- Packet sizes.

### 2. Network Event Logging
The system records captured packet information in `network_events.log`, including timestamps, protocols, addresses, and packet sizes.

### 3. Throughput Calculation
The system calculates throughput for each protocol over a defined time interval and displays the results in bits per second (bps).

### 4. Latency Calculation
The system tracks packet timestamps and calculates latency measurements in milliseconds for TCP and UDP traffic.

### 5. Multithreaded TCP Server
I implemented a TCP server using Python sockets and threading to handle multiple client connections concurrently. Each client is handled in a separate thread.

### 6. Real-Time Statistics
The system periodically displays:
- Number of captured packets.
- Average packet size.
- Number of unique IP addresses.
- Number of unique MAC addresses.
- Number of TCP server connections.

### 7. Data Visualization
I used Matplotlib to generate visualizations, including:
- Throughput over time.
- Latency distribution.
- Protocol usage.

## Technologies Used
- Python
- Scapy
- Socket Programming
- Multithreading
- Matplotlib
- Collections

## Testing Environment
I tested the system in a Wi-Fi network environment using a Lenovo laptop and multiple connected devices.

Network activity was generated through:
- Video streaming.
- File uploads and downloads.
- Messaging applications and web browsing.
- Local TCP client-server communication.

## Results
The project demonstrated real-time packet capture, network event logging, periodic statistics, and graphical visualization of network activity.

The testing results and screenshots are included in the project report.

## Conclusion
Through this project, I developed a practical understanding of network traffic monitoring, packet analysis, TCP communication, multithreading, and network performance metrics using Python.
