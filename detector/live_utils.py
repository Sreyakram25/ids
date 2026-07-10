import subprocess
import time
import os

def capture_and_convert():

    pcap_file = "live_capture.pcap"
    csv_file = "live_capture.csv"

    # Start capture for 10 seconds
    capture_cmd = [
        "tshark",
        "-i", "Wi-Fi",   # On Windows usually Wi-Fi (or Ethernet)
        "-a", "duration:10",
        "-w", pcap_file
    ]

    subprocess.run(capture_cmd)

    # Convert PCAP to CSV
    convert_cmd = [
        "tshark",
        "-r", pcap_file,
        "-T", "fields",
        "-e", "frame.len",
        "-e", "ip.proto",
        "-e", "tcp.len",
        "-e", "tcp.flags",
        "-e", "tcp.window_size",
        "-e", "ip.ttl",
        "-e", "udp.length",
        "-E", "header=y",
        "-E", "separator=,"
    ]

    with open(csv_file, "w") as f:
        subprocess.run(convert_cmd, stdout=f)

    return "live_capture.csv"